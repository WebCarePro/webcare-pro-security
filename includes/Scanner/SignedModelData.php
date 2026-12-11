<?php
declare(strict_types=1);

namespace WebCareProScanner\Scanner;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Reads the signed literal array format emitted by the offline model compiler.
 */
final class SignedModelData {

    private const int MAX_BYTES = 65536;
    private const int MAX_DEPTH = 10;

    /** @return array<string, mixed>|null */
    public static function read(string $path, string $publicKey, bool $allowUnsignedFixture = false): ?array {
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Bounded local artifact read.
        $bytes = @file_get_contents($path, false, null, 0, self::MAX_BYTES + 1);
        if (!is_string($bytes) || strlen($bytes) > self::MAX_BYTES) {
            return null;
        }
        if (!$allowUnsignedFixture) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Bounded detached signature read.
            $signature = trim((string) @file_get_contents($path . '.sig', false, null, 0, 256));
            if (preg_match('/\A[0-9a-fA-F]{128}\z/', $signature) !== 1
                || preg_match('/\A[0-9a-fA-F]{64}\z/', $publicKey) !== 1
                || !function_exists('sodium_crypto_sign_verify_detached')
                || !sodium_crypto_sign_verify_detached(hex2bin($signature), $bytes, hex2bin($publicKey))) {
                return null;
            }
        }

        try {
            $tokens = array_values(array_filter(\PhpToken::tokenize($bytes), static fn(\PhpToken $token): bool => !$token->isIgnorable()));
            $offset = 0;
            while (isset($tokens[$offset]) && !$tokens[$offset]->is(T_RETURN)) {
                $offset++;
            }
            $offset++;
            $value = self::readValue($tokens, $offset, 0);
            if (!is_array($value) || !($tokens[$offset] ?? null)?->is(';') || isset($tokens[$offset + 1])) {
                return null;
            }
            return $value;
        } catch (\UnexpectedValueException $error) {
            return null;
        }
    }

    /** @param list<\PhpToken> $tokens */
    private static function readValue(array $tokens, int &$offset, int $depth): array|string|int|float|bool|null {
        $token = $tokens[$offset++] ?? null;
        if ($depth > self::MAX_DEPTH || $token === null) {
            throw new \UnexpectedValueException('Invalid model data.');
        }
        if ($token->is(['[', T_ARRAY])) {
            $end = $token->is('[') ? ']' : ')';
            if ($token->is(T_ARRAY) && !($tokens[$offset++] ?? null)?->is('(')) {
                throw new \UnexpectedValueException('Invalid model array.');
            }
            $values = [];
            while (!($tokens[$offset] ?? null)?->is($end)) {
                $value = self::readValue($tokens, $offset, $depth + 1);
                if (($tokens[$offset] ?? null)?->is(T_DOUBLE_ARROW)) {
                    if ((!is_string($value) && !is_int($value)) || array_key_exists($value, $values)) {
                        throw new \UnexpectedValueException('Invalid model key.');
                    }
                    $offset++;
                    $values[$value] = self::readValue($tokens, $offset, $depth + 1);
                } else {
                    $values[] = $value;
                }
                if (($tokens[$offset] ?? null)?->is($end)) {
                    break;
                }
                if (!($tokens[$offset++] ?? null)?->is(',')) {
                    throw new \UnexpectedValueException('Invalid model array separator.');
                }
            }
            $offset++;
            return $values;
        }
        if ($token->is(T_CONSTANT_ENCAPSED_STRING) && str_starts_with($token->text, "'")) {
            return strtr(substr($token->text, 1, -1), ["\\\\" => "\\", "\\'" => "'"]);
        }
        $sign = 1;
        if ($token->is('-')) {
            $sign = -1;
            $token = $tokens[$offset++] ?? null;
        }
        if ($token?->is(T_LNUMBER) && ctype_digit($token->text) && strlen($token->text) < 18) {
            return $sign * (int) $token->text;
        }
        if ($token?->is(T_DNUMBER) && is_numeric($token->text) && is_finite((float) $token->text)) {
            return $sign * (float) $token->text;
        }
        return match ($sign === 1 && $token?->is(T_STRING) ? strtolower($token->text) : '') {
            'true' => true,
            'false' => false,
            'null' => null,
            default => throw new \UnexpectedValueException('Unsupported model value.'),
        };
    }
}
