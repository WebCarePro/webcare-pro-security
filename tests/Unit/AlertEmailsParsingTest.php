<?php
declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use WebCareProScanner\System\SettingsManager;

final class AlertEmailsParsingTest extends TestCase
{
    public function test_parse_alert_emails_handles_newlines_commas_semicolons_and_deduplicates(): void
    {
        $raw = "security@example.com\nadmin@example.com, ops@example.com; security@example.com\r\nnot-an-email\n";
        $parsed = SettingsManager::parse_alert_emails($raw);

        $this->assertSame(
            ['security@example.com', 'admin@example.com', 'ops@example.com'],
            $parsed
        );
    }

    public function test_parse_alert_emails_returns_empty_array_for_blank_input(): void
    {
        $this->assertSame([], SettingsManager::parse_alert_emails("   \r\n  "));
    }
}
