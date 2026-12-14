<?php
declare(strict_types=1);

namespace WebCareProScanner\Resource;

use WebCareProScanner\Core\MemoryGuard;
use WebCareProScanner\System\SettingsManager;

if (!defined('ABSPATH')) {
    exit;
}

class ResourceMonitor {
    
    /**
     * Soft yield threshold. A caller can request a more conservative limit.
     */
    private int $max_memory_percent;
    private int $memory_limit;
    private int $batch_cap;
    private float $cpu_start;
    private float $cpu_budget;

    /**
     * Maximum allowed execution time in seconds per batch.
     */
    private $max_time_seconds;

    private $start_time;
    private $files_processed_in_cycle = 0;
    private $throttle_delay_us = 0;
    private $last_status_reason = 'Optimal memory headroom';
    private $mode = 'balanced';
    private $visitor_hits_active = 0;

    public function __construct($max_memory_percent = 65, $max_time_seconds = 18, $mode = 'balanced') {
        $profile = SettingsManager::get('scan_memory_safety_envelope', $mode);
        $this->mode = in_array($profile, ['strict', 'performance'], true) ? $profile : 'balanced';
        $this->batch_cap = match ($this->mode) {
            'strict' => 25,
            'performance' => 150,
            default => 50,
        };
        $ceiling = (int) (100 * MemoryGuard::DEFAULT_CEILING_RATIO);
        $this->max_memory_percent = min((int) $max_memory_percent, $this->mode === 'strict' ? 60 : $ceiling);
        $this->memory_limit = MemoryGuard::get_memory_limit_bytes();
        $this->max_time_seconds = min((float) $max_time_seconds, match ($this->mode) {
            'strict' => 2, 'performance' => 6, default => 4,
        });
        $this->cpu_start = self::cpu_seconds();
        $this->cpu_budget = $this->max_time_seconds / 2;
        $this->start_time         = microtime(true);
        $this->evaluate_environment();
    }

    /**
     * Evaluate system memory, CPU load, and real-time visitor traffic to set pacing and batch limits.
     */
    private function evaluate_environment() {
        $mem_percent = $this->get_memory_usage_percent();

        // 1. Check active real-time visitor traffic (radar)
        $this->visitor_hits_active = (int) get_transient('webcareproscan_active_visitor_traffic_15s');

        // 2. Check OS available memory if on Linux
        $os_low_ram = false;
        if (is_readable('/proc/meminfo')) {
            $meminfo = @file_get_contents('/proc/meminfo');
            if ($meminfo && preg_match('/MemAvailable:\s+(\d+)\s+kB/i', $meminfo, $m)) {
                $avail_mb = ((int) $m[1]) / 1024;
                if ($avail_mb < 80) { // Less than 80MB left on entire server
                    $os_low_ram = true;
                }
            }
        }

        // 3. Dynamic Pacing based on Visitor Traffic and Memory Safety Envelope
        if ($this->visitor_hits_active >= 12) {
            // Live visitors actively browsing/checking out! Courteously pace the scanner
            $this->throttle_delay_us = 35000; // 35ms pause per file
            $this->last_status_reason = "Visitor Radar Active: {$this->visitor_hits_active} live visitor hits in last 15s, courtesy throttling";
        } elseif ($mem_percent >= $this->max_memory_percent || $os_low_ram) {
            $this->throttle_delay_us = 60000; // 60ms pause per file
            $this->last_status_reason = 'Visitor RAM Protection: Approaching memory safe ceiling (' . round($mem_percent, 1) . '%)';
        } else {
            // Check CPU load against available CPU cores
            if (function_exists('sys_getloadavg')) {
                $load = @sys_getloadavg();
                $cores = is_array($load) && ($load[0] ?? 0) > 1.2 ? $this->get_cpu_cores() : 1;
                if (is_array($load) && isset($load[0]) && $cores > 0 && ($load[0] / $cores) > 1.2) {
                    $this->throttle_delay_us = 30000;
                    $this->last_status_reason = 'Visitor CPU Shield: High server load detected, pacing execution';
                    return;
                }
            }
            // Batch size and projected allocations already respond to memory
            // pressure. Keep a short courtesy pause on otherwise idle hosts.
            if ($mem_percent >= ($this->max_memory_percent - 15)) {
                $this->throttle_delay_us = 1000;
                $this->last_status_reason = 'Smaller batches to preserve memory for visitors';
                return;
            }
            $this->throttle_delay_us = 0;
            $this->last_status_reason = 'Turbo Throughput: Spacious memory & CPU headroom (' . round($mem_percent, 1) . '%)';
        }
    }

    /**
     * Calculate complexity weight of a file so heavy scripts consume more "batch budget"
     * than lightweight static files.
     *
     * @param string $filepath
     * @return float
     */
    public static function get_file_weight(string $filepath): float {
        $ext = strtolower(pathinfo($filepath, PATHINFO_EXTENSION));
        $size = @filesize($filepath) ?: 0;

        // Non-PHP static files are extremely lightweight to inspect
        if (!in_array($ext, ['php', 'phtml', 'phar', 'inc'], true)) {
            return 0.2;
        }

        // Lightweight PHP file (< 20KB)
        if ($size < 20480) {
            return 0.8;
        }

        // Standard PHP file (20KB - 100KB)
        if ($size < 102400) {
            return 1.2;
        }

        // Heavy monolithic PHP file (> 250KB) - AST parser takes more cycles
        if ($size > 256000) {
            return 3.0;
        }

        return 1.5;
    }

    /**
     * Dynamically recommend an intelligent batch size (e.g. 1 to 150 files)
     * based on current free memory headroom, server pressure, and active visitor traffic.
     *
     * @param int $default_requested_batch
     * @return int
     */
    public function get_adaptive_batch_size(int $default_requested_batch = 50): int {
        $requested = max(1, min($this->batch_cap, $default_requested_batch));
        $headroom = $this->max_memory_percent - $this->get_memory_usage_percent();
        $free = $this->get_free_memory_mb();
        $factor = match (true) {
            $headroom <= 8 || $free < 60 => 0.25,
            $this->visitor_hits_active > 3 => 0.40,
            $headroom <= 18 || $free < 120 => 0.50,
            default => 1.0,
        };
        return max(1, (int) floor($requested * $factor));
    }

    /**
     * Throttle execution slightly if needed to keep CPU and memory breathing for visitors.
     * Checks if process is nearing safety limit.
     *
     * @return bool True if we need to yield/pause the batch and save state.
     */
    public function throttle_and_check(): bool {
        $this->files_processed_in_cycle++;

        // Inject breathing micro-sleep if throttled
        if ($this->throttle_delay_us > 0) {
            usleep($this->throttle_delay_us);
        }

        // Proactive garbage collection & opcode memory hygiene every 15 files
        if ($this->files_processed_in_cycle % 15 === 0) {
            if (function_exists('gc_collect_cycles')) {
                gc_collect_cycles();
            }
            if (function_exists('gc_mem_caches')) {
                @gc_mem_caches();
            }
        }

        return $this->is_nearing_limits();
    }

    /**
     * Check if the process is approaching resource limits.
     *
     * @return bool True if we need to pause and save state.
     */
    public function is_nearing_limits(int $projected_bytes = 0): bool {
        $projected = MemoryGuard::get_current_usage_bytes() + max(0, $projected_bytes);
        if ($projected >= $this->memory_limit * ($this->max_memory_percent / 100)) {
            $this->last_status_reason = 'Yielding before memory limit (' . $this->max_memory_percent . '% of PHP budget)';
            return true;
        }

        if (self::cpu_seconds() - $this->cpu_start >= $this->cpu_budget) {
            $this->last_status_reason = 'Yielding at the batch CPU budget';
            return true;
        }

        if ($this->get_execution_time() >= $this->max_time_seconds) {
            $this->last_status_reason = 'Yielding: Reached batch execution time budget (' . $this->max_time_seconds . 's)';
            return true;
        }

        return false;
    }

    /**
     * Get real-time governor diagnostics payload for API telemetry and UI progress bar.
     *
     * @return array
     */
    public function get_telemetry_payload(): array {
        $mem_pct = round($this->get_memory_usage_percent(), 1);
        $status_label = 'turbo';
        if ($this->throttle_delay_us >= 50000) {
            $status_label = 'critical_safe';
        } elseif ($this->throttle_delay_us > 0) {
            $status_label = 'throttled_safe';
        }

        return [
            'mode'                 => $this->mode,
            'status'               => $status_label,
            'reason'               => $this->last_status_reason,
            'max_safe_percent'     => $this->max_memory_percent,
            'current_memory_pct'   => $mem_pct,
            'memory_free_mb'       => round($this->get_free_memory_mb(), 1),
            'throttle_delay_ms'    => round($this->throttle_delay_us / 1000, 1),
            'execution_time_sec'   => round($this->get_execution_time(), 2),
            'cpu_budget_sec'       => $this->cpu_budget,
            'wall_budget_sec'      => $this->max_time_seconds,
        ];
    }

    public function get_memory_usage_percent(): float {
        return MemoryGuard::get_current_usage_bytes() * 100.0 / $this->memory_limit;
    }

    public function get_free_memory_mb(): float {
        return max(0.0, ($this->memory_limit - MemoryGuard::get_current_usage_bytes()) / 1048576);
    }

    private static function cpu_seconds(): float {
        $usage = function_exists('getrusage') ? getrusage() : false;
        if (!$usage) {
            return 0.0;
        }
        return ($usage['ru_utime.tv_sec'] ?? 0) + ($usage['ru_stime.tv_sec'] ?? 0)
            + (($usage['ru_utime.tv_usec'] ?? 0) + ($usage['ru_stime.tv_usec'] ?? 0)) / 1000000;
    }

    private function get_execution_time() {
        return microtime(true) - $this->start_time;
    }

    private function get_cpu_cores(): int {
        $win_cores = getenv('NUMBER_OF_PROCESSORS');
        if ($win_cores && is_numeric($win_cores)) {
            return (int) $win_cores;
        }
        if (is_readable('/proc/cpuinfo')) {
            $cpuinfo = @file_get_contents('/proc/cpuinfo');
            if ($cpuinfo) {
                return max(1, substr_count($cpuinfo, 'processor'));
            }
        }
        return 2;
    }
}
