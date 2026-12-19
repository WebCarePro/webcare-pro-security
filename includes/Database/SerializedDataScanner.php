<?php
namespace WebCareProScanner\Database;

if (!defined('ABSPATH')) {
    exit;
}

class SerializedDataScanner {

    /**
     * Explicitly allowed commerce & scheduling classes in database records.
     */
    private const ALLOWED_COMMERCE_CLASSES = [
        'WC_Cart',
        'WC_Customer',
        'WC_Product',
        'WC_Product_Simple',
        'WC_Product_Variable',
        'WC_Product_Variation',
        'WC_Order_Item_Product',
        'WC_Tax',
        'WC_DateTime',
        'WP_Error',
        'WP_Post',
        'WP_User',
        'WP_Term',
        'WP_Role',
        'WP_Theme',
        'WP_Query',
        'WP_User_Query',
        'WP_Term_Query',
        'WP_Comment_Query',
        'WP_Meta_Query',
        'WP_Tax_Query',
        'WP_Date_Query',
        'WP_Dependencies',
        '_WP_Dependency',
        'Requests_Cookie',
        'Yoast_Notification',
        'ActionScheduler_SimpleSchedule',
        'ActionScheduler_IntervalSchedule',
        'ActionScheduler_CronSchedule',
        'ActionScheduler_NullSchedule',
        'CronExpression',
        'DateTime',
        'DateTimeImmutable',
        'DateTimeZone',
        'stdClass',
    ];

    /**
     * Known POP-chain gadget classes across popular Composer packages.
     */
    private const KNOWN_GADGET_PATTERNS = '/^(?:GuzzleHttp\\\\|Monolog\\\\|Symfony\\\\|Illuminate\\\\|PhpOption\\\\|Faker\\\\|Swift_|PendingBroadcast)/i';

    /**
     * Check if a class is an explicitly allowed benign commerce or schedule value object.
     *
     * @param string $class_name
     * @return bool
     */
    public static function is_allowed_commerce_class(string $class_name): bool {
        $clean_class = ltrim($class_name, '\\');
        return in_array($clean_class, self::ALLOWED_COMMERCE_CLASSES, true);
    }

    /**
     * Inspect a serialized payload for dangerous POP gadgets or unauthorized objects without calling unserialize().
     *
     * @param string $payload Raw database value.
     * @return array<string, mixed>|null Finding array if malicious, null if clean.
     */
    public function inspect_serialized_string(string $payload, int $depth = 0): ?array {
        if ($depth > 6 || (strpos($payload, 'O:') === false && strpos($payload, 'C:') === false)) {
            return null;
        }

        $trimmed = trim($payload);
        $classes = [];

        // Strategy 1: Safe structural unserialization with allowed_classes => false prevents regex false positives inside plain text/HTML strings
        $unserialized = self::safe_unserialize($trimmed);
        if ($unserialized !== false || $trimmed === 'b:0;') {
            $nested_serialized = [];
            $this->collect_object_classes_recursive($unserialized, $classes, $nested_serialized);
            foreach ($nested_serialized as $nested_str) {
                $nested_hit = $this->inspect_serialized_string($nested_str, $depth + 1);
                if ($nested_hit !== null) {
                    return $nested_hit;
                }
            }
        } elseif (preg_match('/^(?:[OC]:[+-]?\d+:"|a:\d+:\{|s:\d+:")/', $trimmed) && preg_match_all('/(?:^|[;{])(?:O|C):[+-]?\d+:"([^"]+)"/', $trimmed, $matches)) {
            // Strategy 2: Fallback regex only for malformed/truncated serialized gadget payloads (strict serialized object token boundaries)
            $classes = $matches[1];
        }

        foreach (array_unique($classes) as $class_name) {
            $clean_class = ltrim((string) $class_name, '\\');
            if ($clean_class === '') {
                continue;
            }

            if (preg_match(self::KNOWN_GADGET_PATTERNS, $clean_class)) {
                return [
                    'type'     => 'serialized_pop_gadget',
                    'severity' => 'critical',
                    'class'    => $clean_class,
                    'reason'   => sprintf('Known PHP Object Injection gadget class (%s) detected.', $clean_class),
                ];
            }

            $caf_contracts = (
                class_exists(\WebCareProScanner\Core\CompiledStackManifest::class)
                && method_exists(\WebCareProScanner\Core\CompiledStackManifest::class, 'get_caf_contracts')
            )
                ? \WebCareProScanner\Core\CompiledStackManifest::get_caf_contracts()
                : [];
            $safe_classes = is_array($caf_contracts['safe_serialized_classes'] ?? null)
                ? $caf_contracts['safe_serialized_classes']
                : [];

            $is_allowed_namespace = (
                isset($safe_classes[$clean_class]) ||
                self::is_allowed_commerce_class($clean_class) ||
                str_starts_with($clean_class, 'WC_') ||
                str_starts_with($clean_class, 'FS_') ||
                str_starts_with($clean_class, 'ActionScheduler_') ||
                str_starts_with($clean_class, 'CronExpression') ||
                str_starts_with($clean_class, 'Cron\\') ||
                str_starts_with($clean_class, 'MailChimp_WooCommerce_') ||
                str_starts_with($clean_class, 'WPSEO_') ||
                str_starts_with($clean_class, 'PMXE_') ||
                str_starts_with($clean_class, 'PMXI_') ||
                str_starts_with($clean_class, 'WpOrg\\Requests\\') ||
                str_starts_with($clean_class, 'Gravity_Forms\\') ||
                str_starts_with($clean_class, 'Frm') ||
                str_starts_with($clean_class, 'WooCommerce\\') ||
                str_starts_with($clean_class, 'Elementor\\') ||
                str_starts_with($clean_class, 'WpProQuiz_Model_')
            );

            if (!$is_allowed_namespace) {
                return [
                    'type'     => 'serialized_unexpected_object',
                    'severity' => 'high',
                    'class'    => $clean_class,
                    'reason'   => sprintf('Unauthorized serialized class (%s) found in stateful storage.', $clean_class),
                ];
            }
        }

        return null;
    }

    /**
     * Collect PHP object class names and nested serialized strings from safely unserialized data.
     *
     * @param mixed    $node
     * @param string[] $classes
     * @param string[] $nested_serialized
     */
    private function collect_object_classes_recursive(mixed $node, array &$classes, array &$nested_serialized): void {
        if (is_object($node)) {
            $props = (array) $node;
            if ($node instanceof \__PHP_Incomplete_Class && isset($props['__PHP_Incomplete_Class_Name']) && is_string($props['__PHP_Incomplete_Class_Name'])) {
                $classes[] = $props['__PHP_Incomplete_Class_Name'];
            } else {
                $classes[] = get_class($node);
            }
            foreach ($props as $k => $v) {
                if ($k === '__PHP_Incomplete_Class_Name') {
                    continue;
                }
                $this->collect_object_classes_recursive($v, $classes, $nested_serialized);
            }
            return;
        }

        if (is_array($node)) {
            foreach ($node as $v) {
                $this->collect_object_classes_recursive($v, $classes, $nested_serialized);
            }
            return;
        }

        if (is_string($node) && (strpos($node, 'O:') !== false || strpos($node, 'C:') !== false) && self::is_serialized($node)) {
            $nested_serialized[] = $node;
        }
    }

    /**
     * Safely unserialize a database string without instantiating arbitrary PHP object classes.
     *
     * @param mixed $data Candidate serialized value.
     * @return mixed Unserialized scalars/arrays (objects become __PHP_Incomplete_Class safely) or original value.
     */
    public static function safe_unserialize($data) {
        if (self::is_serialized($data)) {
            // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_unserialize -- Safely disallows class instantiation via allowed_classes => false during security scans.
            return @unserialize(trim((string) $data), ['allowed_classes' => false]);
        }
        return $data;
    }

    /**
     * Check if a string appears to be serialized PHP data.
     *
     * @param mixed $data
     * @return bool
     */
    public static function is_serialized($data) {
        if (!is_string($data)) {
            return false;
        }
        $data = trim($data);
        if ('N;' === $data) {
            return true;
        }
        if (strlen($data) < 4 || ':' !== $data[1]) {
            return false;
        }
        $last = substr($data, -1);
        if (';' !== $last && '}' !== $last) {
            return false;
        }
        $token = $data[0];
        switch ($token) {
            case 's':
                if ('"' !== substr($data, -2, 1)) {
                    return false;
                }
            case 'a':
            case 'O':
            case 'C':
            case 'b':
            case 'i':
            case 'd':
                return (bool) preg_match("/^{$token}:[0-9]+:/s", $data);
        }
        return false;
    }

    /**
     * Safely extract all strings from a serialized data string without executing arbitrary class constructors.
     *
     * @param string $data
     * @return array List of string values extracted
     */
    public function extract_strings_safely($data) {
        $extracted = [];

        if (!is_string($data)) {
            return $extracted;
        }

        // Strategy 1: Safe unserialize with allowed_classes => false
        if (self::is_serialized($data)) {
            $unserialized = @unserialize($data, ['allowed_classes' => false]);
            if ($unserialized !== false || $data === 'b:0;') {
                $this->collect_strings_recursive($unserialized, $extracted);
                return $extracted;
            }
        }

        // Strategy 2: If JSON, safely decode
        $json = json_decode($data, true);
        if (is_array($json)) {
            $this->collect_strings_recursive($json, $extracted);
            return $extracted;
        }

        // Strategy 3: Fallback regex to extract string literals from corrupted or custom serialized strings
        if (preg_match_all('/s:\d+:"(.*?)";/s', $data, $matches)) {
            foreach ($matches[1] as $str) {
                $extracted[] = $str;
                // Check if nested serialized string
                if (self::is_serialized($str)) {
                    $nested = $this->extract_strings_safely($str);
                    $extracted = array_merge($extracted, $nested);
                }
            }
        } else {
            $extracted[] = $data;
        }

        return array_unique($extracted);
    }

    /**
     * Recursively collect strings from arrays or stdClass.
     *
     * @param mixed $node
     * @param array $collector
     */
    private function collect_strings_recursive($node, &$collector) {
        if (is_string($node)) {
            $collector[] = $node;
            // Check for nested serialized or JSON string
            if (self::is_serialized($node) || (strlen($node) > 2 && ($node[0] === '{' || $node[0] === '['))) {
                $nested = $this->extract_strings_safely($node);
                $collector = array_merge($collector, $nested);
            }
        } elseif (is_array($node) || is_object($node)) {
            foreach ((array)$node as $val) {
                $this->collect_strings_recursive($val, $collector);
            }
        }
    }
}
