<?php
declare(strict_types=1);

namespace WebCareProScanner\Scanner;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Blake2bHasher
 *
 * Delegates directly to native `sodium_crypto_generichash()` in 64-bit Linux production
 * environments (mandatory `ext-sodium`), and provides a bit-for-bit RFC 7693 BLAKE2b
 * 64-bit fallback strictly for non-sodium CLI test runners.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class Blake2bHasher {

    private const array SIGMA = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    ];

    /**
     * Compute unkeyed or keyed BLAKE2b digest (`$outLen` in 1..64 bytes).
     */
    public static function hash(string $message, string $key = '', int $outLen = 32): string {
        $outLen = max(1, min(64, $outLen));
        if (function_exists('sodium_crypto_generichash')) {
            // Note: sodium_crypto_generichash enforces min 16 bytes; truncate for 8-byte AST skeleton digests
            // ONLY if sodium rejects <16. Libsodium supports 16..64 bytes, so for <16 use RFC 7693 exact outLen.
            if ($outLen >= 16) {
                return sodium_crypto_generichash($message, $key, $outLen);
            }
        }
        return self::purePhpBlake2b($message, $key, $outLen);
    }

    /**
     * Exact RFC 7693 BLAKE2b (1..64 byte digest, 0..64 byte key) using overflow-safe 64-bit integer arithmetic.
     */
    public static function purePhpBlake2b(string $message, string $key = '', int $outLen = 32): string {
        $keyLen = strlen($key);
        if ($keyLen > 64) {
            $key    = substr($key, 0, 64);
            $keyLen = 64;
        }
        $outLen = max(1, min(64, $outLen));

        $iv = [
            (0x6a09e667 << 32) | 0xf3bcc908,
            (0xbb67ae85 << 32) | 0x84caa73b,
            (0x3c6ef372 << 32) | 0xfe94f82b,
            (0xa54ff53a << 32) | 0x5f1d36f1,
            (0x510e527f << 32) | 0xade682d1,
            (0x9b05688c << 32) | 0x2b3e6c1f,
            (0x1f83d9ab << 32) | 0xfb41bd6b,
            (0x5be0cd19 << 32) | 0x137e2179,
        ];

        $h    = $iv;
        $h[0] ^= (0x01010000 ^ ($keyLen << 8) ^ $outLen);

        $data = ($keyLen > 0)
            ? str_pad($key, 128, "\0") . $message
            : $message;

        $totalLen = strlen($data);
        $offset   = 0;
        $t0       = 0;

        if ($totalLen === 0) {
            self::compress($h, str_repeat("\0", 128), 0, true, $iv);
        } else {
            while ($totalLen - $offset > 128) {
                $t0 += 128;
                self::compress($h, substr($data, $offset, 128), $t0, false, $iv);
                $offset += 128;
            }
            $rem = $totalLen - $offset;
            $t0 += $rem;
            self::compress($h, str_pad(substr($data, $offset), 128, "\0"), $t0, true, $iv);
        }

        $out = '';
        for ($i = 0; $i < 8; $i++) {
            $out .= pack('P', $h[$i]);
        }
        return substr($out, 0, $outLen);
    }

    /**
     * @param list<int> $h
     * @param list<int> $iv
     */
    private static function compress(array &$h, string $block, int $t0, bool $isLast, array $iv): void {
        $m = array_values(unpack('P16', $block) ?: []);
        $v = [
            $h[0], $h[1], $h[2], $h[3], $h[4], $h[5], $h[6], $h[7],
            $iv[0], $iv[1], $iv[2], $iv[3],
            $iv[4] ^ $t0,
            $iv[5],
            $isLast ? ~$iv[6] : $iv[6],
            $iv[7],
        ];

        for ($r = 0; $r < 12; $r++) {
            $s = self::SIGMA[$r % 10];
            self::mix($v, 0, 4, 8, 12, $m[$s[0]], $m[$s[1]]);
            self::mix($v, 1, 5, 9, 13, $m[$s[2]], $m[$s[3]]);
            self::mix($v, 2, 6, 10, 14, $m[$s[4]], $m[$s[5]]);
            self::mix($v, 3, 7, 11, 15, $m[$s[6]], $m[$s[7]]);
            self::mix($v, 0, 5, 10, 15, $m[$s[8]], $m[$s[9]]);
            self::mix($v, 1, 6, 11, 12, $m[$s[10]], $m[$s[11]]);
            self::mix($v, 2, 7, 8, 13, $m[$s[12]], $m[$s[13]]);
            self::mix($v, 3, 4, 9, 14, $m[$s[14]], $m[$s[15]]);
        }

        for ($i = 0; $i < 8; $i++) {
            $h[$i] ^= $v[$i] ^ $v[$i + 8];
        }
    }

    /**
     * @param list<int> $v
     */
    private static function mix(array &$v, int $a, int $b, int $c, int $d, int $x, int $y): void {
        $v[$a] = self::add64(self::add64($v[$a], $v[$b]), $x);
        $v[$d] = self::rotr64($v[$d] ^ $v[$a], 32);
        $v[$c] = self::add64($v[$c], $v[$d]);
        $v[$b] = self::rotr64($v[$b] ^ $v[$c], 24);
        $v[$a] = self::add64(self::add64($v[$a], $v[$b]), $y);
        $v[$d] = self::rotr64($v[$d] ^ $v[$a], 16);
        $v[$c] = self::add64($v[$c], $v[$d]);
        $v[$b] = self::rotr64($v[$b] ^ $v[$c], 63);
    }

    private static function add64(int $a, int $b): int {
        $lo = ($a & 0xFFFFFFFF) + ($b & 0xFFFFFFFF);
        $hi = (($a >> 32) & 0xFFFFFFFF) + (($b >> 32) & 0xFFFFFFFF) + (($lo >> 32) & 1);
        return (($hi & 0xFFFFFFFF) << 32) | ($lo & 0xFFFFFFFF);
    }

    private static function rotr64(int $x, int $n): int {
        $mask = match ($n) {
            32 => 0x00000000FFFFFFFF,
            24 => 0x000000FFFFFFFFFF,
            16 => 0x0000FFFFFFFFFFFF,
            63 => 1,
            default => (1 << (64 - $n)) - 1,
        };
        return (($x >> $n) & $mask) | ($x << (64 - $n));
    }
}
