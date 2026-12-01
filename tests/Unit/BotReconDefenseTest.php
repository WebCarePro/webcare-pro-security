<?php
declare(strict_types=1);

namespace WebCareProScanner\Tests\Unit;

use PHPUnit\Framework\TestCase;
use WebCareProScanner\Firewall\BotReconDefense;

class BotReconDefenseTest extends TestCase {

    protected function setUp(): void {
        parent::setUp();
        $GLOBALS['wp_mock_options'] = [];
        $GLOBALS['wp_mock_transients'] = [];
        $_COOKIE = [];
    }

    public function testPowValidationAcceptsCurrentWindow(): void {
        $ip = '203.0.113.195';
        $ua = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)';
        $challenge = BotReconDefense::generate_challenge($ip, $ua);

        // Find a valid nonce satisfying difficulty (BotReconDefense::POW_DIFFICULTY leading zeros)
        $zeros = str_repeat('0', BotReconDefense::POW_DIFFICULTY);
        $nonce = 0;
        while (true) {
            $digest = hash('sha256', $challenge . ':' . (string) $nonce);
            if (strpos($digest, $zeros) === 0) {
                break;
            }
            $nonce++;
        }

        $isValid = BotReconDefense::verify_pow_solution($challenge, (string) $nonce, $ip, $ua);
        $this->assertTrue($isValid, 'Valid PoW solution in current window must be verified.');

        // Verify anti-replay: immediate subsequent verification with the same nonce must fail
        $isReplay = BotReconDefense::verify_pow_solution($challenge, (string) $nonce, $ip, $ua);
        $this->assertFalse($isReplay, 'Replaying consumed PoW nonce must fail.');
    }

    public function testPowValidationAcceptsPreviousWindowGrace(): void {
        $ip = '203.0.113.195';
        $ua = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)';
        $curWindow = (int) floor(time() / 300);
        $prevChallenge = BotReconDefense::generate_challenge($ip, $ua, $curWindow - 1);

        $zeros = str_repeat('0', BotReconDefense::POW_DIFFICULTY);
        $nonce = 0;
        while (true) {
            $digest = hash('sha256', $prevChallenge . ':' . (string) $nonce);
            if (strpos($digest, $zeros) === 0) {
                break;
            }
            $nonce++;
        }

        $isValid = BotReconDefense::verify_pow_solution($prevChallenge, (string) $nonce, $ip, $ua);
        $this->assertTrue($isValid, 'Valid PoW solution from previous window (window - 1) must be accepted during rollover.');
    }

    public function testCrawlerStatelessFormTokenEndpointsAllowedWhileStateMutationsBlocked(): void {
        $origPost = $_POST;
        try {
            $crawlerUa = 'Mozilla/5.0 (compatible; meta-webindexer/1.1; +https://developers.facebook.com/docs/sharing/webmasters/crawler)';

            // 1. Canonical REST form-token GET/POST allowed via dedicated public token-issuance helper, while POST is NOT classified as read-only crawl
            $this->assertFalse(BotReconDefense::is_read_only_public_crawl('/wp-json/webcare-pro-security/v1/form-token', 'POST'));
            $this->assertTrue(BotReconDefense::is_public_form_token_issuance_request('/wp-json/webcare-pro-security/v1/form-token', 'POST'));
            $this->assertTrue(BotReconDefense::is_public_form_token_issuance_request('/wp-json/webcare-pro-security/v1/form-token', 'GET'));
            $this->assertTrue(BotReconDefense::is_public_form_token_issuance_request('/?rest_route=/webcare-pro-security/v1/form-token', 'POST'));
            $this->assertNull(BotReconDefense::inspect_bot('163.70.128.15', $crawlerUa, [], '/wp-json/webcare-pro-security/v1/form-token', 'POST'));

            // 2. Fallback admin-ajax.php?action=webcare_form_token POST allowed via token-issuance helper
            $_POST = ['action' => 'webcare_form_token'];
            $this->assertFalse(BotReconDefense::is_read_only_public_crawl('/wp-admin/admin-ajax.php?action=webcare_form_token', 'POST'));
            $this->assertTrue(BotReconDefense::is_public_form_token_issuance_request('/wp-admin/admin-ajax.php?action=webcare_form_token', 'POST'));
            $this->assertNull(BotReconDefense::inspect_bot('163.70.128.15', $crawlerUa, [], '/wp-admin/admin-ajax.php?action=webcare_form_token', 'POST'));

            // 3. Action-override smuggling (?action=webcare_form_token with POST action=heartbeat) MUST be blocked
            $_POST = ['action' => 'heartbeat'];
            $this->assertFalse(BotReconDefense::is_public_form_token_issuance_request('/wp-admin/admin-ajax.php?action=webcare_form_token', 'POST'));
            $smuggled = BotReconDefense::inspect_bot('163.70.128.15', $crawlerUa, [], '/wp-admin/admin-ajax.php?action=webcare_form_token', 'POST');
            $this->assertIsArray($smuggled);
            $this->assertSame('BOT-CRAWLER-MUTATION-BLOCKED', $smuggled['id'] ?? null);

            // 4. Other REST/login POSTs from crawlers MUST remain blocked
            $_POST = [];
            $loginPost = BotReconDefense::inspect_bot('163.70.128.15', $crawlerUa, [], '/wp-login.php', 'POST');
            $this->assertIsArray($loginPost);
            $this->assertSame('BOT-CRAWLER-MUTATION-BLOCKED', $loginPost['id'] ?? null);
        } finally {
            $_POST = $origPost;
        }
    }

    public function testProgressiveWarningBlockPageRendersWithoutSprintfValueError(): void {
        $origServer = $_SERVER;
        try {
            $_SERVER['REQUEST_METHOD']  = 'POST';
            $_SERVER['REQUEST_URI']     = '/contact/';
            $_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36';

            $settings = \WebCareProScanner\System\SettingsManager::get_settings();
            $settings['waf_enable_progressive_warnings'] = true;
            update_option('webcareproscan_settings', $settings);

            $rule = [
                'id'          => 'RATE-LIMIT-GLOBAL-BURST',
                'name'        => 'Traffic Velocity Checkpoint',
                'category'    => 'Rate Limiting',
                'description' => 'Unusual burst detected.',
                'is_warning'  => true,
                'strike_info' => [
                    'strike'            => 1,
                    'max_strikes'       => 4,
                    'is_terminal_ban'   => false,
                    'remaining_strikes' => 3,
                ],
            ];

            ob_start();
            \WebCareProScanner\Firewall\Core\ViolationResponder::render_block_page($rule, '192.0.2.44', 'WEBCARE-TESTWARN');
            $html = (string) ob_get_clean();

            $this->assertStringContainsString('Security Warning Level:', $html);
            $this->assertStringContainsString('width:100%; height:6px;', $html);
            $this->assertStringContainsString('width:25%; height:100%;', $html);
        } finally {
            $_SERVER = $origServer;
        }
    }
}
