<?php
declare(strict_types=1);

namespace WebCareProScanner\WordPress;

use WebCareProScanner\Findings\Finding;
use WebCareProScanner\Resource\ResourceMonitor;

if (!defined('ABSPATH')) {
    exit;
}

class WordPressSecurityScanner {

    private $user_scanner;
    private $persistence_scanner;
    private $config_scanner;
    private $cron_scanner;
    private $hook_sentinel;

    public function __construct() {
        $this->user_scanner = new UserScanner();
        $this->persistence_scanner = new PersistenceScanner();
        $this->config_scanner = new ConfigScanner();
        $this->cron_scanner = new CronScanner();
        $this->hook_sentinel = new HookInfiltrationSentinel();
    }

    /**
     * Run all WordPress security & persistence audits.
     *
     * @param string $scan_id
     * @param string $lease_token Mandatory cryptographic lease token when run within an active scan.
     * @return Finding[]
     */
    public function scan(string $scan_id, string $lease_token = '', ?array &$cursor = null): array {
        if (!empty($scan_id) && empty($lease_token)) {
            throw new \InvalidArgumentException(esc_html__('Valid scan lease token is required for security scanner execution.', 'webcare-pro-security'));
        }

        $findings = [];
        $monitor = new ResourceMonitor(65, 20);
        $step = max(0, (int) ($cursor['step'] ?? 0));
        while ($step < 5) {
            if ($monitor->is_nearing_limits(4194304)) {
                if ($cursor === null) {
                    throw new \RuntimeException('WordPress checks paused before the resource limit.');
                }
                break;
            }
            $result = match ($step) {
                0 => $this->user_scanner->scan($scan_id, false, $lease_token),
                1 => $this->persistence_scanner->scan($scan_id),
                2 => $this->config_scanner->scan($scan_id),
                3 => $this->cron_scanner->scan($scan_id),
                4 => $this->hook_sentinel->scan($scan_id),
            };
            $findings = array_merge($findings, $result);
            ++$step;
            if ($cursor !== null) {
                break;
            }
        }
        if ($cursor !== null) {
            $cursor = ['step' => $step, 'complete' => $step >= 5];
        }
        return $findings;
    }
}
