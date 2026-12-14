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
 * Immutable single-read, shared token and hash container for PHP and
 * text source files (<= 512 KB). Eliminates redundant disk reads and repeated tokenization
 * across Obfuscation, Deobfuscation, Webshell, AST Taint, Skeleton, and Quorum stages while
 * enforcing strict Scope #0 (top-level) vs Scope #1..K (callable) guard isolation and
 * dead-branch capability/nonce stuffing rejection.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final readonly class ParsedFileContext {

    public const int DEFAULT_MAX_BYTES = 524288; // 512 KB

    /**
     * PHP-like extensions eligible for PHP tokenization.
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
        'current_user_can'          => true,
        'current_user_can_for_blog' => true,
        'is_super_admin'            => true,
        'user_can'                  => true,
    ];

    private const array NONCE_GUARD_FUNCS = [
        'wp_verify_nonce'         => true,
        'check_admin_referer'     => true,
        'check_ajax_referer'      => true,
        'rest_cookie_check_errors' => true,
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
        'esc_sql'                 => true,
        'wp_kses_post'            => true,
        'wp_kses'                 => true,
    ];

    private const array PRESERVED_SUPERGLOBALS = [
        '$_get'     => true,
        '$_post'    => true,
        '$_request' => true,
        '$_cookie'  => true,
        '$_files'   => true,
        '$_server'  => true,
        '$_env'     => true,
        '$globals'  => true,
        '$wpdb'     => true,
    ];

    private const array SENSITIVE_SKELETON_STRINGS = [
        'eval'                             => true,
        'system'                           => true,
        'exec'                             => true,
        'passthru'                         => true,
        'shell_exec'                       => true,
        'proc_open'                        => true,
        'popen'                            => true,
        'pcntl_exec'                       => true,
        'assert'                           => true,
        'base64_decode'                    => true,
        'gzinflate'                        => true,
        'gzuncompress'                     => true,
        'str_rot13'                        => true,
        'create_function'                  => true,
        'unserialize'                      => true,
        'wp_insert_user'                   => true,
        'administrator'                    => true,
        'default_role'                     => true,
        'users_can_register'               => true,
        'auto_prepend_file'                => true,
        'php://input'                      => true,
        'php://filter'                     => true,
        'show_in_abilities'                => true,
        'wp_interactivity_as_dangerous_html' => true,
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
     * @param list<array{
     *   scope_id: int,
     *   name: string,
     *   start_line: int,
     *   end_line: int,
     *   cap_guard_line: ?int,
     *   nonce_guard_line: ?int,
     *   sanitizer_line: ?int,
     *   has_capability_guard: bool,
     *   has_nonce_guard: bool,
     *   has_sanitizer: bool,
     *   is_public_nopriv_hook: bool,
     *   is_top_level: bool
     * }> $scopeGuards
     * @param bool   $fileHasCapabilityGuard
     * @param bool   $fileHasNonceGuard
     * @param bool   $fileHasSanitizer
     * @param bool   $isHighRiskZone
     * @param bool   $isVendorOrBuilderPath
     * @param array{
     *   scope_id: int,
     *   start_line: int,
     *   end_line: int,
     *   cap_guard_line: ?int,
     *   nonce_guard_line: ?int,
     *   sanitizer_line: ?int,
     *   has_capability_guard: bool,
     *   has_nonce_guard: bool,
     *   has_sanitizer: bool,
     *   is_public_nopriv_hook: bool,
     *   is_top_level: bool,
     *   has_top_level_exec_token: bool
     * } $topLevelScope
     * @param int    $nonTriviaTokenCount
     * @param float  $commentRatio
     * @param float  $oopMethodRatio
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
        public array $topLevelScope = [
            'scope_id'                 => 0,
            'start_line'               => 1,
            'end_line'                 => 1,
            'cap_guard_line'           => null,
            'nonce_guard_line'         => null,
            'sanitizer_line'           => null,
            'has_capability_guard'     => false,
            'has_nonce_guard'          => false,
            'has_sanitizer'            => false,
            'is_public_nopriv_hook'    => false,
            'is_top_level'             => true,
            'has_top_level_exec_token' => false,
        ],
        public int $nonTriviaTokenCount = 0,
        public float $commentRatio = 0.0,
        public float $oopMethodRatio = 0.0,
    ) {}

    /**
     * Read and construct a ParsedFileContext once for a file <= $maxBytes.
     * Returns null when unreadable, empty, or larger than $maxBytes (caller should stream-scan).
     */
    public static function fromFile(string $filePath, int $maxBytes = self::DEFAULT_MAX_BYTES, bool $measureBudget = false): ?self {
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
        return self::fromContent($filePath, $raw, $measureBudget);
    }

    /**
     * Construct a ParsedFileContext directly from an in-memory content buffer.
     */
    public static function fromContent(string $filePath, string $rawContent, bool $measureBudget = false): self {
        $normPath  = str_replace('\\', '/', $filePath);
        $normLower = strtolower($normPath);
        $ext       = strtolower((string) pathinfo($normLower, PATHINFO_EXTENSION));
        $fileSize  = strlen($rawContent);

        $rawSha256Bin = hash('sha256', $rawContent, true);
        $rawSha256Hex = bin2hex($rawSha256Bin);
        $lfSha256Hex  = str_contains($rawContent, "\r\n")
            ? hash('sha256', str_replace("\r\n", "\n", $rawContent))
            : $rawSha256Hex;

        // Normalize CRLF and classic Mac CR-only line endings for line-accurate AST/regex analysis
        $parseContent = str_contains($rawContent, "\r")
            ? str_replace(["\r\n", "\r"], "\n", $rawContent)
            : $rawContent;

        $isHighRisk = self::matchesAny($normLower, self::HIGH_RISK_MARKERS);
        $isVendor   = !$isHighRisk && self::matchesAny($normLower, self::VENDOR_BUILDER_MARKERS);

        $shouldTokenize = self::isPhpExtension($normLower, $ext)
            && str_contains($parseContent, '<?');

        $tokens              = [];
        $commentStrippedCode = $parseContent;
        $scopeGuards         = [];
        $fileCap             = false;
        $fileNonce           = false;
        $fileSanitizer       = false;
        $topLevelScope       = [
            'scope_id'                 => 0,
            'start_line'               => 1,
            'end_line'                 => max(1, substr_count($parseContent, "\n") + 1),
            'cap_guard_line'           => null,
            'nonce_guard_line'         => null,
            'sanitizer_line'           => null,
            'has_capability_guard'     => false,
            'has_nonce_guard'          => false,
            'has_sanitizer'            => false,
            'is_public_nopriv_hook'    => false,
            'is_top_level'             => true,
            'has_top_level_exec_token' => false,
        ];
        $nonTriviaCount      = 0;
        $commentRatio        = 0.0;
        $oopMethodRatio      = 0.0;

        if ($shouldTokenize) {
            if (!class_exists(MemoryGuard::class) || MemoryGuard::can_safely_tokenize_content($parseContent)) {
                $tokens = \PhpToken::tokenize($parseContent);
            } elseif ($measureBudget) {
                $tokens = MemoryGuard::tokenize_scan_source($parseContent);
            }
        }
        if ($tokens !== []) {
            $parsed              = self::singlePassTokenIndex($tokens, $parseContent);
            $commentStrippedCode = $parsed['comment_stripped'];
            $scopeGuards         = $parsed['scope_guards'];
            $fileCap             = $parsed['file_cap'];
            $fileNonce           = $parsed['file_nonce'];
            $fileSanitizer       = $parsed['file_sanitizer'];
            $topLevelScope       = $parsed['top_level_scope'];
            $nonTriviaCount      = $parsed['non_trivia_count'];
            $commentRatio        = $parsed['comment_ratio'];
            $oopMethodRatio      = $parsed['oop_method_ratio'];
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
            topLevelScope: $topLevelScope,
            nonTriviaTokenCount: $nonTriviaCount,
            commentRatio: $commentRatio,
            oopMethodRatio: $oopMethodRatio,
        );
    }

    /**
     * Return isolated capability/nonce/sanitizer guard state for a given 1-based line number.
     * Top-level Scope #0 lines NEVER inherit capability or nonce guards from class methods (Scope #1..K),
     * and guards placed AFTER the target line or inside dead branches (`if (0 && ...)`) are rejected.
     *
     * @return array{
     *   scope_id: int,
     *   is_top_level: bool,
     *   is_public_nopriv_hook: bool,
     *   has_capability_guard: bool,
     *   has_nonce_guard: bool,
     *   has_sanitizer: bool
     * }
     */
    public function scopeAtLine(int $line): array {
        $best     = null;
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
            $isNopriv = !empty($best['is_public_nopriv_hook']);
            $capLine  = $best['cap_guard_line'] ?? null;
            $nonLine  = $best['nonce_guard_line'] ?? null;
            $sanLine  = $best['sanitizer_line'] ?? null;

            return [
                'scope_id'              => (int) ($best['scope_id'] ?? 1),
                'is_top_level'          => false,
                'is_public_nopriv_hook' => $isNopriv,
                'has_capability_guard'  => !$isNopriv && $capLine !== null && $capLine <= $line,
                'has_nonce_guard'       => $nonLine !== null && $nonLine <= $line,
                'has_sanitizer'         => $sanLine !== null && $sanLine <= $line,
            ];
        }

        // Top-level Scope #0: strictly isolated from callable scopes Scope #1..K!
        if (!empty($this->tokens)) {
            $tCapLine = $this->topLevelScope['cap_guard_line'] ?? null;
            $tNonLine = $this->topLevelScope['nonce_guard_line'] ?? null;
            $tSanLine = $this->topLevelScope['sanitizer_line'] ?? null;
            $tNopriv  = !empty($this->topLevelScope['is_public_nopriv_hook']);

            return [
                'scope_id'              => 0,
                'is_top_level'          => true,
                'is_public_nopriv_hook' => $tNopriv,
                'has_capability_guard'  => !$tNopriv && $tCapLine !== null && $tCapLine <= $line,
                'has_nonce_guard'       => $tNonLine !== null && $tNonLine <= $line,
                'has_sanitizer'         => $tSanLine !== null && $tSanLine <= $line,
            ];
        }

        return [
            'scope_id'              => 0,
            'is_top_level'          => true,
            'is_public_nopriv_hook' => false,
            'has_capability_guard'  => false,
            'has_nonce_guard'       => false,
            'has_sanitizer'         => false,
        ];
    }

    /**
     * Compute deterministic 64-bit (8 raw bytes) normalized AST skeleton hash (`WCPSKEL1`)
     * invariant under `PHP-Scoper` / `Strauss` / `Mozart` namespace prefixing while preserving
     * superglobals, dangerous sink names, top-level code structure, and high-entropy string separation.
     */
    public function computeAstSkeletonHash64(): string {
        if (empty($this->tokens) || $this->nonTriviaTokenCount < 25) {
            return '';
        }

        $stream = '';
        $count  = count($this->tokens);

        for ($i = 0; $i < $count; $i++) {
            $tok = $this->tokens[$i];
            if ($tok->id === T_WHITESPACE || $tok->id === T_COMMENT || $tok->id === T_DOC_COMMENT) {
                continue;
            }

            // Erase `namespace ...;` / `namespace ... {` and file-level `use ...;` prefixes rewritten by PHP-Scoper/Strauss.
            // Preserve closure `function () use ($var)` by checking that the next non-trivia token is NOT `(`.
            if ($tok->id === T_NAMESPACE || $tok->id === T_USE) {
                $nextNonTrivia = null;
                for ($k = $i + 1; $k < $count; $k++) {
                    if ($this->tokens[$k]->id !== T_WHITESPACE && $this->tokens[$k]->id !== T_COMMENT && $this->tokens[$k]->id !== T_DOC_COMMENT) {
                        $nextNonTrivia = $this->tokens[$k];
                        break;
                    }
                }
                if ($tok->id === T_NAMESPACE || ($nextNonTrivia !== null && $nextNonTrivia->text !== '(')) {
                    $stream .= pack('n', $tok->id);
                    while ($i + 1 < $count) {
                        $i++;
                        $tText = $this->tokens[$i]->text;
                        if ($tText === ';' || $tText === '{') {
                            $stream .= $tText;
                            break;
                        }
                    }
                    continue;
                }
            }

            if ($tok->id === T_VARIABLE) {
                $vLower = strtolower($tok->text);
                if (isset(self::PRESERVED_SUPERGLOBALS[$vLower])) {
                    $stream .= 'SG:' . $vLower;
                } else {
                    $stream .= 'V';
                }
                continue;
            }

            if ($tok->id === T_LNUMBER || $tok->id === T_DNUMBER) {
                $stream .= 'N';
                continue;
            }

            if ($tok->id === T_CONSTANT_ENCAPSED_STRING) {
                $unquoted = trim($tok->text, "\"'");
                $lower    = strtolower($unquoted);
                if (
                    isset(self::SENSITIVE_SKELETON_STRINGS[$lower])
                    || str_ends_with($lower, '.php')
                    || str_ends_with($lower, '.phtml')
                    || str_ends_with($lower, '.phar')
                    || str_ends_with($lower, '.ico')
                ) {
                    $stream .= 'S:' . $lower;
                } elseif (str_contains($unquoted, '\\') || (strlen($unquoted) > 12 && preg_match('/\A[A-Za-z0-9_\\\\]+\z/', $unquoted) === 1)) {
                    $stream .= 'S_FQCN';
                } elseif (strlen($unquoted) > 64) {
                    $stream .= (self::shannonEntropy($unquoted) >= 4.7) ? 'S_HI_ENT' : 'S_LO_LONG';
                } else {
                    $stream .= 'S';
                }
                continue;
            }

            if ($tok->id === T_NAME_QUALIFIED || $tok->id === T_NAME_FULLY_QUALIFIED) {
                $pos  = strrpos($tok->text, '\\');
                $tail = strtolower($pos !== false ? substr($tok->text, $pos + 1) : $tok->text);
                $stream .= pack('n', T_STRING) . $tail;
                continue;
            }

            if ($tok->id === T_STRING) {
                $stream .= pack('n', T_STRING) . strtolower($tok->text);
                continue;
            }

            $stream .= pack('n', $tok->id) . $tok->text;
        }

        if ($stream === '') {
            return '';
        }

        return Blake2bHasher::hash($stream, '', 8);
    }

    /**
     * Single linear pass over PHP tokens building comment-stripped code, brace-balanced execution scopes
     * (`Scope #0` vs `Scope #1..K`), dead-branch guard filtering, and nopriv hook bindings.
     *
     * @param list<\PhpToken> $tokens
     * @return array{
     *   comment_stripped: string,
     *   scope_guards: list<array<string, mixed>>,
     *   file_cap: bool,
     *   file_nonce: bool,
     *   file_sanitizer: bool,
     *   top_level_scope: array<string, mixed>,
     *   non_trivia_count: int,
     *   comment_ratio: float,
     *   oop_method_ratio: float
     * }
     */
    private static function singlePassTokenIndex(array $tokens, string $rawContent): array {
        $masked       = '';
        $offset       = 0;
        $hasComments  = false;
        $commentBytes = 0;

        $scopeStack       = [];
        $scopeGuards      = [];
        $braceDepth       = 0;
        $classBraceDepths = [];
        $pendingClass     = false;
        $pendingFnStart   = null;
        $pendingFnName    = '';
        $pendingArrowFn   = null;
        $nextScopeId      = 1;

        $deadBranchDepths = [];
        $inDeadCondition  = false;
        $deadCondParen    = 0;
        $pendingDeadBody  = false;

        $fileCap        = false;
        $fileNonce      = false;
        $fileSanitizer  = false;
        $nonTriviaCount = 0;
        $oopTokens      = 0;

        $topLevelScope = [
            'scope_id'                 => 0,
            'start_line'               => 1,
            'end_line'                 => max(1, substr_count($rawContent, "\n") + 1),
            'cap_guard_line'           => null,
            'nonce_guard_line'         => null,
            'sanitizer_line'           => null,
            'has_capability_guard'     => false,
            'has_nonce_guard'          => false,
            'has_sanitizer'            => false,
            'is_public_nopriv_hook'    => false,
            'is_top_level'             => true,
            'has_top_level_exec_token' => false,
        ];

        $topExecWords = [
            'eval' => true, 'assert' => true, 'system' => true, 'exec' => true,
            'passthru' => true, 'shell_exec' => true, 'proc_open' => true, 'popen' => true,
            'pcntl_exec' => true, 'create_function' => true, 'call_user_func' => true,
            'call_user_func_array' => true, 'array_map' => true, 'unserialize' => true,
        ];

        $count = count($tokens);
        for ($i = 0; $i < $count; $i++) {
            $tok = $tokens[$i];

            if ($tok->id === T_COMMENT || $tok->id === T_DOC_COMMENT) {
                $hasComments   = true;
                $commentBytes += strlen($tok->text);
                $masked       .= substr($rawContent, $offset, $tok->pos - $offset);
                $masked       .= (string) preg_replace('/[^\r\n]/', ' ', $tok->text);
                $offset        = $tok->pos + strlen($tok->text);
                continue;
            }

            if ($tok->id === T_WHITESPACE) {
                continue;
            }

            $nonTriviaCount++;
            if (!empty($classBraceDepths)) {
                $oopTokens++;
            }

            // Detect dead-branch `if (0 ...)`, `if (false ...)`, `if (null ...)`, `if ('' ...)`
            if ($tok->id === T_IF || $tok->id === T_ELSEIF) {
                if (self::isDeadIfCondition($tokens, $i, $count)) {
                    $inDeadCondition = true;
                    $deadCondParen   = 0;
                    $pendingDeadBody = false;
                }
            }

            if ($inDeadCondition) {
                if ($tok->text === '(') {
                    $deadCondParen++;
                } elseif ($tok->text === ')') {
                    $deadCondParen--;
                    if ($deadCondParen <= 0) {
                        $inDeadCondition = false;
                        $pendingDeadBody = true;
                    }
                }
            }

            $inDeadCode = $inDeadCondition || !empty($deadBranchDepths);

            if ($tok->id === T_CLASS || $tok->id === T_INTERFACE || $tok->id === T_TRAIT || $tok->id === T_ENUM) {
                // Exclude `::class`
                $prevTok = self::prevNonTrivia($tokens, $i);
                if ($prevTok === null || $prevTok->id !== T_DOUBLE_COLON) {
                    $pendingClass = true;
                }
            }

            if ($tok->id === T_FUNCTION) {
                $pendingFnStart = $tok->line;
                $pendingFnName  = '';
                $nextTok        = self::nextNonTrivia($tokens, $i, $count);
                if ($nextTok !== null && $nextTok->id === T_STRING) {
                    $pendingFnName = strtolower($nextTok->text);
                } elseif ($nextTok !== null && $nextTok->text === '&') {
                    $afterAmp = self::nextNonTrivia($tokens, $i + 1, $count);
                    if ($afterAmp !== null && $afterAmp->id === T_STRING) {
                        $pendingFnName = strtolower($afterAmp->text);
                    }
                }
                continue;
            }

            if ($tok->id === T_FN) {
                $pendingArrowFn = [
                    'scope_id'              => $nextScopeId++,
                    'name'                  => 'fn@' . $tok->line,
                    'start_line'            => $tok->line,
                    'end_line'              => $tok->line,
                    'cap_guard_line'        => null,
                    'nonce_guard_line'      => null,
                    'sanitizer_line'        => null,
                    'has_capability_guard'  => false,
                    'has_nonce_guard'       => false,
                    'has_sanitizer'         => false,
                    'is_public_nopriv_hook' => false,
                    'is_top_level'          => false,
                    'paren_depth'           => 0,
                    'seen_arrow'            => false,
                ];
                continue;
            }

            if ($pendingArrowFn !== null) {
                if ($tok->id === T_DOUBLE_ARROW) {
                    $pendingArrowFn['seen_arrow'] = true;
                } elseif ($tok->text === '(' || $tok->text === '[' || $tok->text === '{') {
                    $pendingArrowFn['paren_depth']++;
                } elseif ($tok->text === ')' || $tok->text === ']' || $tok->text === '}') {
                    if ($pendingArrowFn['paren_depth'] > 0) {
                        $pendingArrowFn['paren_depth']--;
                    } elseif ($pendingArrowFn['seen_arrow']) {
                        $pendingArrowFn['end_line'] = $tok->line;
                        $scopeGuards[]              = self::finalizeScopeRecord($pendingArrowFn);
                        $pendingArrowFn             = null;
                    }
                } elseif ($pendingArrowFn['seen_arrow'] && $pendingArrowFn['paren_depth'] === 0 && ($tok->text === ';' || $tok->text === ',')) {
                    $pendingArrowFn['end_line'] = $tok->line;
                    $scopeGuards[]              = self::finalizeScopeRecord($pendingArrowFn);
                    $pendingArrowFn             = null;
                }
            }

            if ($tok->text === '{' || $tok->id === T_CURLY_OPEN || $tok->id === T_DOLLAR_OPEN_CURLY_BRACES) {
                $braceDepth++;
                if ($pendingDeadBody) {
                    $deadBranchDepths[] = $braceDepth;
                    $pendingDeadBody    = false;
                }
                if ($pendingClass && $pendingFnStart === null) {
                    $classBraceDepths[] = $braceDepth;
                    $pendingClass       = false;
                }
                if ($pendingFnStart !== null) {
                    $scopeStack[] = [
                        'scope_id'              => $nextScopeId++,
                        'name'                  => $pendingFnName !== '' ? $pendingFnName : ('closure@' . $pendingFnStart),
                        'depth'                 => $braceDepth,
                        'start_line'            => $pendingFnStart,
                        'cap_guard_line'        => null,
                        'nonce_guard_line'      => null,
                        'sanitizer_line'        => null,
                        'has_capability_guard'  => false,
                        'has_nonce_guard'       => false,
                        'has_sanitizer'         => false,
                        'is_public_nopriv_hook' => false,
                        'is_top_level'          => false,
                    ];
                    $pendingFnStart = null;
                    $pendingFnName  = '';
                }
                continue;
            }

            if ($tok->text === ';') {
                $pendingFnStart  = null;
                $pendingFnName   = '';
                $pendingDeadBody = false;
                continue;
            }

            if ($tok->text === '}') {
                if (!empty($deadBranchDepths) && end($deadBranchDepths) === $braceDepth) {
                    array_pop($deadBranchDepths);
                }
                if (!empty($classBraceDepths) && end($classBraceDepths) === $braceDepth) {
                    array_pop($classBraceDepths);
                }
                if (!empty($scopeStack)) {
                    $topIdx = count($scopeStack) - 1;
                    if ($scopeStack[$topIdx]['depth'] === $braceDepth) {
                        $closed        = array_pop($scopeStack);
                        $closed['end_line'] = $tok->line;
                        $scopeGuards[] = self::finalizeScopeRecord($closed);
                    }
                }
                if ($braceDepth > 0) {
                    $braceDepth--;
                }
                continue;
            }

            // Track top-level dangerous exec tokens (`Scope #0` outside functions/classes)
            if (empty($scopeStack) && $pendingArrowFn === null && empty($classBraceDepths)) {
                if ($tok->id === T_EVAL || ($tok->id === T_STRING && isset($topExecWords[strtolower($tok->text)]))) {
                    $topLevelScope['has_top_level_exec_token'] = true;
                }
            }

            // Security guards (ignored inside dead branches!)
            if (!$inDeadCode && ($tok->id === T_STRING || $tok->id === T_NAME_FULLY_QUALIFIED)) {
                $fnName = strtolower(ltrim($tok->text, '\\'));
                $isCap  = isset(self::CAPABILITY_GUARD_FUNCS[$fnName]);
                $isNon  = isset(self::NONCE_GUARD_FUNCS[$fnName]);
                $isSan  = isset(self::SANITIZER_FUNCS[$fnName]);

                if ($isCap || $isNon || $isSan) {
                    $nextTok = self::nextNonTrivia($tokens, $i, $count);
                    if ($nextTok !== null && $nextTok->text === '(') {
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
                            if ($isCap && $scopeStack[$topIdx]['cap_guard_line'] === null) {
                                $scopeStack[$topIdx]['cap_guard_line']       = $tok->line;
                                $scopeStack[$topIdx]['has_capability_guard'] = true;
                            }
                            if ($isNon && $scopeStack[$topIdx]['nonce_guard_line'] === null) {
                                $scopeStack[$topIdx]['nonce_guard_line'] = $tok->line;
                                $scopeStack[$topIdx]['has_nonce_guard']  = true;
                            }
                            if ($isSan && $scopeStack[$topIdx]['sanitizer_line'] === null) {
                                $scopeStack[$topIdx]['sanitizer_line'] = $tok->line;
                                $scopeStack[$topIdx]['has_sanitizer']  = true;
                            }
                        } elseif ($pendingArrowFn !== null) {
                            if ($isCap && $pendingArrowFn['cap_guard_line'] === null) {
                                $pendingArrowFn['cap_guard_line']       = $tok->line;
                                $pendingArrowFn['has_capability_guard'] = true;
                            }
                            if ($isNon && $pendingArrowFn['nonce_guard_line'] === null) {
                                $pendingArrowFn['nonce_guard_line'] = $tok->line;
                                $pendingArrowFn['has_nonce_guard']  = true;
                            }
                            if ($isSan && $pendingArrowFn['sanitizer_line'] === null) {
                                $pendingArrowFn['sanitizer_line'] = $tok->line;
                                $pendingArrowFn['has_sanitizer']  = true;
                            }
                        } else {
                            if ($isCap && $topLevelScope['cap_guard_line'] === null) {
                                $topLevelScope['cap_guard_line']       = $tok->line;
                                $topLevelScope['has_capability_guard'] = true;
                            }
                            if ($isNon && $topLevelScope['nonce_guard_line'] === null) {
                                $topLevelScope['nonce_guard_line'] = $tok->line;
                                $topLevelScope['has_nonce_guard']  = true;
                            }
                            if ($isSan && $topLevelScope['sanitizer_line'] === null) {
                                $topLevelScope['sanitizer_line'] = $tok->line;
                                $topLevelScope['has_sanitizer']  = true;
                            }
                        }
                    }
                }
            }
        }

        $commentStripped = $hasComments
            ? ($masked . substr($rawContent, $offset))
            : $rawContent;

        // Mark callable scopes bound to unauthenticated nopriv / __return_true routes
        $publicCallbacks = self::extractPublicNoprivCallbacks($commentStripped);
        if (!empty($publicCallbacks)) {
            if (!empty($publicCallbacks['__file_nopriv__'])) {
                $topLevelScope['is_public_nopriv_hook'] = true;
            }
            foreach ($scopeGuards as &$sg) {
                $n = strtolower((string) ($sg['name'] ?? ''));
                if ($n !== '' && isset($publicCallbacks[$n])) {
                    $sg['is_public_nopriv_hook'] = true;
                } elseif (str_starts_with($n, 'closure@') && !empty($publicCallbacks['__closure_lines__'][(int) ($sg['start_line'] ?? 0)])) {
                    $sg['is_public_nopriv_hook'] = true;
                }
            }
            unset($sg);
        }

        $rawLen         = max(1, strlen($rawContent));
        $commentRatio   = min(1.0, round($commentBytes / $rawLen, 4));
        $oopMethodRatio = $nonTriviaCount > 0 ? min(1.0, round($oopTokens / $nonTriviaCount, 4)) : 0.0;

        return [
            'comment_stripped' => $commentStripped,
            'scope_guards'     => $scopeGuards,
            'file_cap'         => $fileCap,
            'file_nonce'       => $fileNonce,
            'file_sanitizer'   => $fileSanitizer,
            'top_level_scope'  => $topLevelScope,
            'non_trivia_count' => $nonTriviaCount,
            'comment_ratio'    => $commentRatio,
            'oop_method_ratio' => $oopMethodRatio,
        ];
    }

    /**
     * Detect `if (0 ...)`, `if (false ...)`, `if (null ...)`, `if ('' ...)` dead-branch guard stuffing.
     *
     * @param list<\PhpToken> $tokens
     */
    private static function isDeadIfCondition(array $tokens, int $ifIdx, int $count): bool {
        $openIdx = null;
        for ($k = $ifIdx + 1; $k < $count && $k <= $ifIdx + 5; $k++) {
            if ($tokens[$k]->id === T_WHITESPACE || $tokens[$k]->id === T_COMMENT || $tokens[$k]->id === T_DOC_COMMENT) {
                continue;
            }
            if ($tokens[$k]->text === '(') {
                $openIdx = $k;
            }
            break;
        }
        if ($openIdx === null) {
            return false;
        }

        $firstTok = self::nextNonTrivia($tokens, $openIdx, $count);
        if ($firstTok === null) {
            return false;
        }
        $tLower = strtolower($firstTok->text);
        $isAlwaysFalseLiteral = (
            $tLower === 'false'
            || $tLower === '0'
            || $tLower === 'null'
            || $tLower === "''"
            || $tLower === '""'
        );
        if (!$isAlwaysFalseLiteral) {
            return false;
        }

        // Verify next non-trivia token is `)` or `&&` / `and` (so `if (0 === $x)` is NOT falsely treated as dead!)
        $firstIdx = null;
        for ($k = $openIdx + 1; $k < $count; $k++) {
            if ($tokens[$k] === $firstTok) {
                $firstIdx = $k;
                break;
            }
        }
        if ($firstIdx === null) {
            return false;
        }
        $afterFirst = self::nextNonTrivia($tokens, $firstIdx, $count);
        if ($afterFirst === null) {
            return false;
        }
        return (
            $afterFirst->text === ')'
            || $afterFirst->id === T_BOOLEAN_AND
            || $afterFirst->id === T_LOGICAL_AND
        );
    }

    /**
     * Extract callback names bound to `wp_ajax_nopriv_*`, `admin_post_nopriv_*`, or REST `__return_true`.
     *
     * @return array<string, bool>
     */
    private static function extractPublicNoprivCallbacks(string $code): array {
        $out = [];
        if (preg_match_all('/add_action\s*\(\s*[\'"](?:wp_ajax_nopriv_|admin_post_nopriv_)[^\'"]+[\'"]\s*,\s*(?:[\'"]([a-zA-Z0-9_\\\\]+)[\'"]|\[\s*[^,\]]+,\s*[\'"]([a-zA-Z0-9_]+)[\'"]\s*\])/i', $code, $m)) {
            $out['__file_nopriv__'] = true;
            foreach ($m[1] as $fn) {
                if ($fn !== '') {
                    $out[strtolower(ltrim($fn, '\\'))] = true;
                }
            }
            foreach ($m[2] as $method) {
                if ($method !== '') {
                    $out[strtolower($method)] = true;
                }
            }
        }
        if (preg_match('/register_rest_route\s*\([^;]+[\'"]permission_callback[\'"]\s*=>\s*[\'"]__return_true[\'"]/is', $code) === 1) {
            $out['__file_nopriv__'] = true;
            if (preg_match_all('/[\'"]callback[\'"]\s*=>\s*(?:[\'"]([a-zA-Z0-9_\\\\]+)[\'"]|\[\s*[^,\]]+,\s*[\'"]([a-zA-Z0-9_]+)[\'"]\s*\])/i', $code, $rm)) {
                foreach ($rm[1] as $fn) {
                    if ($fn !== '') {
                        $out[strtolower(ltrim($fn, '\\'))] = true;
                    }
                }
                foreach ($rm[2] as $method) {
                    if ($method !== '') {
                        $out[strtolower($method)] = true;
                    }
                }
            }
        }
        if (preg_match_all('/add_action\s*\(\s*[\'"](?:wp_ajax_nopriv_|admin_post_nopriv_)[^\'"]+[\'"]\s*,\s*(?:static\s+)?function\b/i', $code, $cm, PREG_OFFSET_CAPTURE)) {
            $out['__file_nopriv__'] = true;
            foreach ($cm[0] as $hit) {
                $lineNo = substr_count(substr($code, 0, (int) $hit[1]), "\n") + 1;
                $out['__closure_lines__'][$lineNo]     = true;
                $out['__closure_lines__'][$lineNo + 1] = true;
            }
        }
        return $out;
    }

    /**
     * @param array<string, mixed> $scope
     * @return array<string, mixed>
     */
    private static function finalizeScopeRecord(array $scope): array {
        return [
            'scope_id'              => (int) ($scope['scope_id'] ?? 1),
            'name'                  => (string) ($scope['name'] ?? ''),
            'start_line'            => (int) ($scope['start_line'] ?? 1),
            'end_line'              => (int) ($scope['end_line'] ?? 1),
            'cap_guard_line'        => $scope['cap_guard_line'] ?? null,
            'nonce_guard_line'      => $scope['nonce_guard_line'] ?? null,
            'sanitizer_line'        => $scope['sanitizer_line'] ?? null,
            'has_capability_guard'  => !empty($scope['has_capability_guard']),
            'has_nonce_guard'       => !empty($scope['has_nonce_guard']),
            'has_sanitizer'         => !empty($scope['has_sanitizer']),
            'is_public_nopriv_hook' => !empty($scope['is_public_nopriv_hook']),
            'is_top_level'          => false,
        ];
    }

    /**
     * @param list<\PhpToken> $tokens
     */
    private static function nextNonTrivia(array $tokens, int $idx, int $count): ?\PhpToken {
        for ($k = $idx + 1; $k < $count; $k++) {
            if ($tokens[$k]->id !== T_WHITESPACE && $tokens[$k]->id !== T_COMMENT && $tokens[$k]->id !== T_DOC_COMMENT) {
                return $tokens[$k];
            }
        }
        return null;
    }

    /**
     * @param list<\PhpToken> $tokens
     */
    private static function prevNonTrivia(array $tokens, int $idx): ?\PhpToken {
        for ($k = $idx - 1; $k >= 0; $k--) {
            if ($tokens[$k]->id !== T_WHITESPACE && $tokens[$k]->id !== T_COMMENT && $tokens[$k]->id !== T_DOC_COMMENT) {
                return $tokens[$k];
            }
        }
        return null;
    }

    public static function shannonEntropy(string $bytes): float {
        $len = strlen($bytes);
        if ($len === 0) {
            return 0.0;
        }
        $counts = count_chars($bytes, 1);
        $ent    = 0.0;
        foreach ($counts as $c) {
            $p    = $c / $len;
            $ent -= $p * log($p, 2);
        }
        return $ent;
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
