<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * PreloadCompiler
 *
 * Clean-slate Firewall domain compiler facade and static PCRE AST complexity
 * validator for pre-boot auto_prepend_file rules. Rejects delimiter-escape
 * trailing backslashes, backreferences, recursive subroutines, callouts, and
 * arbitrarily nested quantifiers / quantified alternations (ReDoS).
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class PreloadCompiler {

    public const int MAX_REGEX_BYTES           = 256;
    public const int MAX_QUANTIFIER_BOUND      = 100;
    public const int PRELOAD_BACKTRACK_LIMIT   = 10000;
    public const int MAX_MATCH_SUBJECT_BYTES   = 16384;

    /**
     * Statically validate a user-supplied regex fragment (without delimiters)
     * against delimiter escape, backreference, recursion, and ReDoS constructs.
     */
    public static function validateUserRegex(string $pattern): bool {
        $len = strlen($pattern);
        if ($len === 0 || $len > self::MAX_REGEX_BYTES) {
            return false;
        }

        // Reject control characters (allow horizontal tab only)
        if (preg_match('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', $pattern) === 1) {
            return false;
        }

        // Reject odd trailing backslashes that would escape the closing ~ delimiter
        if (preg_match('/(\\\\+)$/', $pattern, $trail) === 1 && (strlen($trail[1]) % 2) === 1) {
            return false;
        }

        // Reject backreferences (\1-\9, \g{...}, \g1, \k<...>), recursive subroutines, callouts, and \K
        if (
            preg_match('/(?<!\\\\)(?:\\\\\\\\)*\\\\(?:[1-9]|g(?:\{|[+-]?\d)|k[<{`\']|K)/', $pattern) === 1
            || preg_match('/\(\?(?:R|0|[+-]?\d+|&[A-Za-z_][A-Za-z0-9_]*|P>[A-Za-z_][A-Za-z0-9_]*|C)/', $pattern) === 1
        ) {
            return false;
        }

        // Balanced-parenthesis group-stack walk catching arbitrarily nested quantifiers & quantified alternations
        $stack   = [['hasQuantifier' => false, 'hasAlternation' => false]];
        $inClass = false;
        $i       = 0;

        while ($i < $len) {
            $ch = $pattern[$i];

            if ($ch === '\\') {
                $i += 2;
                continue;
            }

            if ($inClass) {
                if ($ch === '[' && ($i + 1) < $len && in_array($pattern[$i + 1], [':', '.', '='], true)) {
                    $delim = $pattern[$i + 1];
                    $end   = strpos($pattern, $delim . ']', $i + 2);
                    if ($end === false) {
                        return false;
                    }
                    $i = $end + 2;
                    continue;
                }
                if ($ch === ']') {
                    $inClass = false;
                }
                $i++;
                continue;
            }

            if ($ch === '[') {
                $inClass = true;
                $i++;
                if ($i < $len && $pattern[$i] === '^') {
                    $i++;
                }
                if ($i < $len && $pattern[$i] === ']') {
                    $i++;
                }
                continue;
            }

            if ($ch === '(') {
                $stack[] = ['hasQuantifier' => false, 'hasAlternation' => false];
                $i++;
                // Skip standard non-capturing / lookaround / named-group headers so `?` is not treated as a quantifier
                if ($i < $len && $pattern[$i] === '?') {
                    $i++;
                    if ($i < $len && $pattern[$i] === 'P') {
                        $i++;
                    }
                    if ($i < $len && ($pattern[$i] === '<' || $pattern[$i] === '\'')) {
                        $closeDelim = $pattern[$i] === '<' ? '>' : '\'';
                        if ($closeDelim === '>' && ($i + 1) < $len && ($pattern[$i + 1] === '=' || $pattern[$i + 1] === '!')) {
                            $i += 2;
                        } else {
                            $endName = strpos($pattern, $closeDelim, $i + 1);
                            if ($endName === false) {
                                return false;
                            }
                            $i = $endName + 1;
                        }
                    } elseif ($i < $len && in_array($pattern[$i], [':', '=', '!', '>'], true)) {
                        $i++;
                    } else {
                        while ($i < $len && preg_match('/^[A-Za-z\-]$/', $pattern[$i]) === 1) {
                            $i++;
                        }
                        if ($i < $len && $pattern[$i] === ':') {
                            $i++;
                        }
                    }
                }
                continue;
            }

            if ($ch === '|') {
                $stack[count($stack) - 1]['hasAlternation'] = true;
                $i++;
                continue;
            }

            if ($ch === ')') {
                if (count($stack) <= 1) {
                    return false;
                }
                $closed = array_pop($stack);
                $i++;

                $quant = self::consumeQuantifier($pattern, $i, $len);
                if ($quant === null) {
                    return false;
                }
                $i = $quant['next'];

                if ($quant['found']) {
                    if ($closed['hasQuantifier'] && $quant['canRepeat']) {
                        return false;
                    }
                    if ($closed['hasAlternation'] && $quant['canRepeat']) {
                        return false;
                    }
                    $stack[count($stack) - 1]['hasQuantifier'] = true;
                } elseif ($closed['hasQuantifier']) {
                    $stack[count($stack) - 1]['hasQuantifier'] = true;
                }
                continue;
            }

            if ($ch === '*' || $ch === '+' || $ch === '?' || $ch === '{') {
                $quant = self::consumeQuantifier($pattern, $i, $len);
                if ($quant === null) {
                    return false;
                }
                if ($quant['found']) {
                    $stack[count($stack) - 1]['hasQuantifier'] = true;
                    $i = $quant['next'];
                    continue;
                }
            }

            $i++;
        }

        if ($inClass || count($stack) !== 1) {
            return false;
        }

        $wrapped = self::wrapSafeRegex($pattern);
        if ($wrapped === null) {
            return false;
        }

        $prevBt = ini_get('pcre.backtrack_limit');
        // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- Temporarily clamp PCRE backtrack ceiling during user-regex compile verification.
        @ini_set('pcre.backtrack_limit', (string) self::PRELOAD_BACKTRACK_LIMIT);
        try {
            $ok = @preg_match($wrapped, '') !== false;
        } finally {
            if ($prevBt !== false) {
                // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged
                @ini_set('pcre.backtrack_limit', (string) $prevBt);
            }
        }

        return $ok;
    }

    /**
     * Safely wrap a validated user regex fragment in `~...~<flags>` delimiters
     * without double-escaping already-escaped `~` characters.
     */
    public static function wrapSafeRegex(string $pattern, string $flags = 'i'): ?string {
        if ($pattern === '' || strlen($pattern) > self::MAX_REGEX_BYTES) {
            return null;
        }
        if (preg_match('/(\\\\+)$/', $pattern, $trail) === 1 && (strlen($trail[1]) % 2) === 1) {
            return null;
        }
        $safeFlags = preg_replace('/[^imsuxADU]/', '', $flags) ?? 'i';
        $escaped   = (string) preg_replace('/(?<!\\\\)((?:\\\\\\\\)*)~/', '$1\\~', $pattern);
        return '~' . $escaped . '~' . $safeFlags;
    }

    /**
     * Evaluate a user regex safely against a bounded subject with clamped PCRE backtrack limit.
     */
    public static function matchBounded(
        string $pattern,
        string $subject,
        int $backtrackLimit = self::PRELOAD_BACKTRACK_LIMIT,
        int $maxSubjectBytes = self::MAX_MATCH_SUBJECT_BYTES
    ): bool {
        if (!self::validateUserRegex($pattern)) {
            return false;
        }
        $wrapped = self::wrapSafeRegex($pattern);
        if ($wrapped === null) {
            return false;
        }

        $bounded = strlen($subject) > $maxSubjectBytes ? substr($subject, 0, $maxSubjectBytes) : $subject;
        $limit   = max(1000, min(50000, $backtrackLimit));
        $prevBt  = ini_get('pcre.backtrack_limit');
        // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- Temporarily clamp PCRE backtrack ceiling during user-regex evaluation.
        @ini_set('pcre.backtrack_limit', (string) $limit);
        try {
            return @preg_match($wrapped, $bounded) === 1;
        } finally {
            if ($prevBt !== false) {
                // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged
                @ini_set('pcre.backtrack_limit', (string) $prevBt);
            }
        }
    }

    /**
     * @return array<string, mixed>
     */
    public static function compile(): array {
        return MicroWafCompiler::compile();
    }

    public static function deactivate(): bool {
        $res = MicroWafCompiler::uninstall_preload();
        return is_array($res) ? !empty($res['success']) : (bool) $res;
    }

    public static function isActiveInRuntime(): bool {
        return MicroWafCompiler::is_active_in_runtime();
    }

    public static function getCompiledFilePath(): string {
        return MicroWafCompiler::get_compiled_file_path();
    }

    /**
     * Parse an optional PCRE quantifier (`*`, `+`, `?`, `{m}`, `{m,}`, `{m,n}`) plus
     * optional lazy (`?`) or possessive (`+`) modifier starting at $pos.
     *
     * @return array{found: bool, canRepeat: bool, next: int}|null Null signals invalid/oversized quantifier.
     */
    private static function consumeQuantifier(string $pattern, int $pos, int $len): ?array {
        if ($pos >= $len) {
            return ['found' => false, 'canRepeat' => false, 'next' => $pos];
        }

        $ch = $pattern[$pos];
        if ($ch === '*' || $ch === '+' || $ch === '?') {
            $next = $pos + 1;
            if ($next < $len && ($pattern[$next] === '?' || $pattern[$next] === '+')) {
                $next++;
            }
            return [
                'found'     => true,
                'canRepeat' => $ch !== '?',
                'next'      => $next,
            ];
        }

        if ($ch === '{') {
            $slice = substr($pattern, $pos, 24);
            if (preg_match('/^\{(\d+)(?:,(\d*))?\}/', $slice, $m) === 1) {
                $min = (int) $m[1];
                $hasComma = str_contains($m[0], ',');
                $max = !$hasComma ? $min : ($m[2] !== '' ? (int) $m[2] : null);
                if ($min > self::MAX_QUANTIFIER_BOUND || ($max !== null && ($max > self::MAX_QUANTIFIER_BOUND || $max < $min))) {
                    return null;
                }
                $next = $pos + strlen($m[0]);
                if ($next < $len && ($pattern[$next] === '?' || $pattern[$next] === '+')) {
                    $next++;
                }
                return [
                    'found'     => true,
                    'canRepeat' => ($max === null || $max > 1 || $min > 1),
                    'next'      => $next,
                ];
            }
        }

        return ['found' => false, 'canRepeat' => false, 'next' => $pos];
    }
}
