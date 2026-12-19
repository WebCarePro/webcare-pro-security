=== WebCare Pro Security & Firewall ===
Contributors: miralamin
Tags: security, malware, ai-security, firewall, 2fa
Requires at least: 7.0
Tested up to: 7.2
Requires PHP: 8.3
Stable tag: 0.0.1
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

WordPress firewall, malware scanning, file integrity, and login protection for single-site installations.

== Description ==

WebCare Pro Security & Firewall by Mir Alamin helps you investigate suspicious files, firewall events and account activity. Requires single-site WordPress 7.0+, PHP 8.3+, 64-bit Linux, OpenSSL 3.0+ and libsodium.

Key features
* **Malware scanning.** Check PHP files, uploads and database content. Large scans can resume. Review incomplete coverage in diagnostics.
* **Recovery.** Compare files with available checksums, review diffs and quarantine eligible files. Reinstall packages through WordPress or your host, then rescan.
* **Firewall.** Inspect requests by route and site profile. Automatic IP bans require repeated confirmed incidents and exclude sensitive shopping flows.
* **Diagnostics.** Review suggested rules, privacy settings, System Doctor and Plugin Conflict Checker.
* **Alerts.** Configure event notifications and optional HTTPS webhooks.
* **Storage.** Ask your host to set WEBCARE_WAF_STORAGE_DIR to a writable directory outside the web root, unique to this installation. The webhook queue and combined Cloudflare deployment require this isolation. When no storage path is configured, a new scan can create an owner-only folder beside the document root if PHP has permission. Scan queues and reports use that folder. Sensitive work pauses if isolation cannot be verified. Strict Local Mode blocks HTTP isolation checks.
* **Account security.** Configure TOTP or passkeys. Strict Local Mode is on by default.

Optional server integration

The WordPress firewall works without a PHP startup script. Optional early filtering requires a separate, host-managed launcher and private storage outside the web root. WordPress prepares signed data and leaves PHP startup settings unchanged. If a trial build already manages a startup script, disconnect it before replacing that installation. Keep the host launcher in place until your hosting administrator has restored the previous configuration, refreshed PHP and checked that the site loads.

== Screenshots ==

1. Cyber Command Center & Threat Dashboard with dynamic SVG Security Health Meter and 1-click audit console.
2. Multi-Vector Deep Malware Scanner showing real-time file inspection, heuristic detection, and issue classification.
3. Proactive Web Application Firewall (WAF) rule matrix with Layer 7 protection and real-time incident blocking.
4. Cloudflare Edge Defense dashboard showing Anycast edge sync, rate limiting, and automated IP ban integration.
5. In-Page Visual Code Diff Viewer Modal comparing altered files directly against pristine WordPress.org mirrors.
6. Session Sentinel & Live Device Manager providing real-time origin IP inspection and remote session revocation.

== Installation ==

1. Upload the `webcare-pro-security` folder to the `/wp-content/plugins/` directory, or install directly through the WordPress plugins dashboard.
2. Activate the plugin through the 'Plugins' menu in WordPress.
3. Open **WebCare Pro** in the admin sidebar and review the suggested site profile.
4. Run a scan and confirm the site’s important workflows, such as forms, checkout, or account changes, before broadening firewall enforcement.

== Frequently Asked Questions ==

= Does WebCare Pro Security & Firewall slow down my website? =
The scanner processes work in batches and can hand work to a background worker. Resource use depends on your server, site size, and enabled modules. The scan diagnostics report engines that needed to stop early.

= What makes the Cryptographic Secret Vault different from other plugins? =
The vault encrypts supported plugin secrets at rest. Protect the server-side key and your backups as well as the database.

= Can I use Cloudflare Free Plan with this plugin? =
Cloudflare integration is optional. Open Cloudflare Free planner in the dashboard for local guidance on caching, redirects, compression, privacy, headers, custom WAF rules and rate limiting. The local preview works without a token. The Cloudflare tab in Settings loads saved preferences locally. A separate capacity check in Settings or the planner reads the selected group and makes no changes. Missing or incomplete responses mean capacity is unknown. Available rules, lists, and rate limits depend on your plan and zone configuration. Review the proposed rules before deploying them. The combined Free deployment requires a configured origin secret and an active Free zone matching the site hostname. The login limit applies across the zone. Run wp webcare edge preview offline, then wp webcare edge preflight with Cloudflare access enabled. Use wp webcare edge rollback to restore the last recorded changes while the rules still match.

= Does this plugin phone home or collect telemetry? =
Learning Mode lasts 24 hours, including when a route is manually put into learning. The Firewall settings show the remaining time and let administrators start a new window. Confirmed exploit checks continue during learning.

Strict Local Mode is enabled by default for outbound HTTP channels. DNS reputation checks require the Site DNS and TLS Diagnostics channel. Strict Local Mode uses local scheduling or browser batches for scan continuation. The plugin has no product analytics or phone-home tracking. Review and enable individual outbound channels in Privacy settings to use optional external services.

= Does this plugin support WordPress Multisite? =
No. WebCare Pro Security & Firewall is built for single-site WordPress 7.0+ / PHP 8.3+ on 64-bit Linux servers (OpenSSL 3.0+ and libsodium) and fails closed on WordPress Multisite.

= What if I get locked out? How do I unblock myself? =
If you lose access, check whether the response came from the local firewall, a login cooldown, or Cloudflare. Review the relevant event or edge rule before applying an emergency override.

1. Emergency wp-config.php Whitelist (Fastest & Recommended):
Add this single line to your wp-config.php file (above the "/* That's all, stop editing! */" line) with your public IP address:
define('WEBCAREPROSCAN_OVERRIDE_WHITELIST_IP', '203.0.113.1');
This applies to the plugin’s emergency local whitelist. Remove the override after troubleshooting. If Cloudflare enforces the block, review the matching edge rule in Cloudflare.

2. Emergency Firewall Bypass:
To temporarily disable the plugin’s local WAF during troubleshooting, use the following constant. Remove it after resolving the issue.
define('WEBCAREPROSCAN_DISABLE_WAF', true);

3. Reset Login Lockouts via WP-CLI:
If you have SSH/terminal access, simply run:
wp option delete webcareproscan_login_lockouts

4. Database / phpMyAdmin:
In your database tool, browse the wp_options table and delete the option named webcareproscan_login_lockouts.

== External Services ==

Strict Local Mode blocks optional outbound connections by default. To use a service, turn off Strict Local Mode, allow its Privacy channel and configure the feature. Reverse these steps to stop future requests. Hosts receive ordinary network metadata including the server address. Each provider controls its own retention. Local logs follow your retention settings.

1. WordPress.org Checksum & Core Source APIs
* Service: WordPress Foundation (https://api.wordpress.org/core/checksums/1.0/, https://core.svn.wordpress.org and https://downloads.wordpress.org/plugin-checksums/).
* Purpose: Check WordPress core and plugin integrity against official checksums and clean core reference files.
* Data sent: WordPress version, locale, plugin slug/version, and potentially site URL in WordPress HTTP metadata.
* When: Enabled integrity checks or full scans.
* WordPress licensing: https://wordpress.org/about/license/
* Privacy Policy: https://wordpress.org/about/privacy/

2. WordPress.org Subversion Repository Mirrors & Theme Downloads
* Service: WordPress Foundation (https://plugins.svn.wordpress.org, https://themes.svn.wordpress.org and https://downloads.wordpress.org/theme/).
* Purpose: Fetch original source files and official theme archives for integrity comparison.
* Data Sent: Plugin/theme slug, file path, and version number.
* When: Administrator-requested comparisons and enabled integrity checks.
* WordPress licensing: https://wordpress.org/about/license/
* Privacy Policy: https://wordpress.org/about/privacy/

3. Blocklist.de & Tor Project Exit List Threat Feeds
* Service: Blocklist.de (https://www.blocklist.de) and The Tor Project (https://check.torproject.org).
* Purpose: Update local abuse and Tor exit lists.
* Data sent: Public feed requests.
* When: Enabled manual or scheduled refreshes.
* Blocklist.de Terms and Privacy Policy: https://www.blocklist.de/en/terms.html
* Tor exit-list documentation: https://metrics.torproject.org/collector.html
* Tor privacy notice (browser and VPN): https://www.torproject.org/about/privacy_policy/ It does not specify exit-list request retention.

4. OpenAI API (Optional)
* Service: OpenAI, LLC (https://openai.com).
* Purpose: AI code analysis of suspicious code snippets.
* Data sent: Redacted evidence, requested context, credentials and chosen model.
* When: The administrator selects this provider and requests AI analysis.
* Terms of Service: https://openai.com/policies/services-agreement/
* Privacy Policy: https://openai.com/policies/privacy-policy/

5. Google Gemini API (Optional)
* Service: Google LLC (https://ai.google.dev).
* Purpose: AI code analysis of suspicious code snippets.
* Data sent: Redacted evidence, requested context, credentials and chosen model.
* When: The administrator selects this provider and requests AI analysis.
* Terms of Service: https://aistudio.google.com/docs/terms
* Privacy Policy: https://policies.google.com/privacy

6. Anthropic Claude API (Optional)
* Service: Anthropic, PBC (https://www.anthropic.com).
* Purpose: AI code analysis of suspicious code snippets.
* Data sent: Redacted evidence, requested context, credentials and chosen model.
* When: The administrator selects this provider and requests AI analysis.
* Terms of Service: https://www.anthropic.com/legal/commercial-terms
* Privacy Policy: https://www.anthropic.com/legal/privacy

7. DeepSeek & OpenRouter APIs (Optional)
* Service: DeepSeek (https://platform.deepseek.com) and OpenRouter (https://openrouter.ai).
* Purpose: Alternative AI code analysis providers for suspicious code snippets and threat explanations.
* Data sent: Redacted evidence, requested context, credentials and chosen model.
* When: The administrator selects this provider and requests AI analysis.
* DeepSeek API Terms: https://cdn.deepseek.com/policies/en-US/deepseek-open-platform-terms-of-service.html
* DeepSeek Terms of Use: https://cdn.deepseek.com/policies/en-US/deepseek-terms-of-use.html
* DeepSeek Privacy Policy: https://cdn.deepseek.com/policies/en-US/deepseek-privacy-policy.html
* OpenRouter Terms of Service: https://openrouter.ai/terms
* OpenRouter Privacy Policy: https://openrouter.ai/privacy

For services 8 through 12, disable the webhook channel, destination or event to stop queued delivery. The plugin checks consent again before sending. Tests send a sample notification. A recipient can retain previously delivered messages. Up to 50 deliveries can wait locally. Temporary failures retry up to three total attempts. An interruption after remote acceptance may cause a duplicate.

8. Slack Webhook API (Optional)
* Service: Slack Technologies (https://slack.com).
* Purpose: Sends optional security incident notifications to the administrator's designated Slack channel.
* Notification fields include alert title and severity.
* When: Selected events via WP-Cron after enabling the outbound channel, destination and event, or an explicit test.
* Terms of Service: https://slack.com/main-services-agreement
* Privacy Policy: https://slack.com/trust/privacy/privacy-policy

9. Discord Webhook API (Optional)
* Service: Discord Inc. (https://discord.com).
* Purpose: Sends optional security incident notifications to the administrator's designated Discord channel.
* Notification fields include alert title and severity.
* When: Selected events via WP-Cron after enabling the outbound channel, destination and event, or an explicit test.
* Terms of Service: https://discord.com/terms
* Privacy Policy: https://discord.com/privacy

10. ClickUp Automation API (Optional)
* Service: ClickUp (https://clickup.com).
* Purpose: Creates automated DevSecOps tasks on critical security threats.
* Notification fields include task title, severity and event code.
* When: Selected events via WP-Cron after enabling the outbound channel, destination and event, or an explicit test.
* Terms of Service: https://clickup.com/terms
* Privacy Policy: https://clickup.com/terms/privacy

11. Asana API & Automations (Optional)
* Service: Asana Inc. (https://asana.com).
* Purpose: Creates automated project management tasks on security findings.
* Notification fields include task title, severity and event code.
* When: Selected events via WP-Cron after enabling the outbound channel, destination and event, or an explicit test.
* Terms of Service: https://asana.com/terms/api-terms
* Privacy Policy: https://asana.com/terms/privacy-statement

12. Generic Automation Webhooks (Zapier, Make.com, n8n) (Optional)
* Service: User-specified automation endpoints.
* Purpose: Dispatches structured JSON event payloads to trigger custom enterprise DevSecOps automation workflows.
* Notification fields include event code, title, severity and timestamp.
* When: Selected events via WP-Cron after enabling the outbound channel, destination and event, or an explicit test.

* Zapier Terms and Privacy: https://zapier.com/legal/terms-of-service and https://zapier.com/privacy
* Make Terms and Privacy: https://www.make.com/terms-and-conditions and https://www.make.com/privacy-notice
* n8n hosted service Terms and Privacy: https://n8n.io/legal/self-serve-terms/ and https://n8n.io/legal/privacy/

13. Cloudflare API v4 (Optional)
* Service: Cloudflare Inc. (https://www.cloudflare.com).
* Purpose: Deploys edge WAF rules, wp-login rate limiting, and IP access block rules to Cloudflare CDN, and purges edge cache.
* Data Sent: Configured account or zone information and authentication, managed rules, the configured origin header secret for the requested transform and eligible IP entries if separate address synchronization is enabled. The combined Free deployment does not create account lists. Review and undo managed rules before disconnecting. Disabling the channel stops new requests and leaves existing rules at Cloudflare.
* When: After the Cloudflare channel and integration are enabled, during requested configuration and enabled synchronization or proxy-list refreshes.
* Capacity checks: An administrator can request a read of zone details and one rule group from the dashboard or WP-CLI. This sends the token, zone ID and requested rule phases to Cloudflare. The planner returns counts and does not retain provider rule bodies. Cloudflare may retain request logs. Disable the Cloudflare outbound channel to stop further checks. Opening a documentation link visits Cloudflare in your browser.
* Terms of Service: https://www.cloudflare.com/terms/
* Privacy Policy: https://www.cloudflare.com/privacypolicy/

14. Have I Been Pwned API (HIBP)
* Service: Troy Hunt / Have I Been Pwned (https://haveibeenpwned.com).
* Purpose: Verifies whether user-submitted passwords or administrator accounts have been compromised in known global data breaches using k-Anonymity mathematical privacy model.
* Data sent: Only the first five hexadecimal characters of the SHA-1 password hash.
* When: Triggered during password audits or administrator login checks when HIBP Breach Shield is enabled.
* Terms of Use: https://haveibeenpwned.com/TermsOfUse
* API documentation: https://haveibeenpwned.com/API/v3
* Privacy Policy: https://haveibeenpwned.com/Privacy

15. NIST National Vulnerability Database (NVD)
* Service: National Institute of Standards and Technology (NIST) (https://nvd.nist.gov).
* Purpose: Queries official CVE vulnerability descriptions and severity metrics for detected WordPress core, theme, and plugin vulnerabilities.
* Data Sent: Public feed filters such as dates or software identifiers, or a CVE identifier for individual lookups.
* When: During configured feed refreshes or on-demand vulnerability lookups when the matching channel is enabled.
* Copyright and disclaimers: https://www.nist.gov/copyrights-disclaimers
* Privacy Policy: https://www.nist.gov/admr/oism/site-privacy

16. Stamparm Ipsum & Threat Intelligence Feeds
* Service: Stamparm Ipsum Project (https://github.com/stamparm/ipsum).
* Purpose: Downloads curated feeds of suspicious IP addresses and known malicious scanners to update the local firewall blocklist.
* Data Sent: Requests for public feed files. No site content is included in the feed request.
* When: Triggered on-demand or during scheduled threat intelligence sync when enabled by administrator.
* Feed license: https://github.com/stamparm/ipsum/blob/master/LICENSE
* GitHub Privacy Statement (feed hosting): https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement

17. Spamhaus DROP (Optional Threat Intelligence Feed)
* Service: Spamhaus Don't Route Or Peer (DROP) public CIDR feed (https://www.spamhaus.org/blocklists/do-not-route-or-peer/).
* Purpose: Downloads public CIDR data for local firewall checks.
* Data Sent: An HTTPS GET request for the public list, without the WordPress site URL or visitor data.
* When: Runs only when Strict Local Mode is off and both the Threat Intelligence IP feed channel and the public CIDR feed are enabled.
* DROP Fair Use Policy: https://www.spamhaus.org/blocklists/drop-fair-use-policy/
* Privacy Notice: https://www.spamhaus.com/privacy-notice/

18. Domain Reputation & DNSBL Threat Providers (Spamhaus, SURBL, SpamCop, Barracuda) (Optional)
* Service: Public Domain Name System Blacklist providers (Spamhaus https://www.spamhaus.com, SURBL https://www.surbl.org, SpamCop https://www.spamcop.net and Barracuda Central https://www.barracudacentral.org).
* Purpose: Queries domain and host IP reputation against public DNSBL zones to alert administrators if the site domain or server IP has been blacklisted for malware or spam distribution.
* Data Sent: DNS queries can disclose the site domain name or resolved IP address to the configured DNS resolver and DNSBL provider.
* When: Disabled by default (`privacy_allow_site_diagnostics = false`). Runs only when the administrator explicitly enables Site DNS and TLS Diagnostics and Strict Local Mode is off.
* Spamhaus Terms of Use: https://www.spamhaus.com/terms-and-conditions/ (DNSBL Usage: https://www.spamhaus.org/blocklists/dnsbl-fair-use-policy/)
* Spamhaus Privacy Notice: https://www.spamhaus.com/privacy-notice/
* SURBL publishes its free query limits at https://www.surbl.org/usage-policy. A separate privacy policy for these DNS queries could not be verified. The resolver and SURBL may process the queried domain and resolver address. Leave diagnostics off if those terms are unsuitable.
* SpamCop Policies and Disclaimers: https://www.spamcop.net/fom-serve/cache/400.html
* SpamCop Privacy FAQ: https://mailsc.spamcop.net/fom-serve/cache/168.html
* Barracuda website terms: https://trust.barracuda.com/legal/website-terms. Confirm resolver eligibility with Barracuda Central before enabling diagnostics.
* Barracuda privacy notice: https://trust.barracuda.com/privacy

19. WPVulnerability API (WordPress CVE Feed)
* Service: WPVulnerability (https://www.wpvulnerability.net).
* Purpose: Queries publicly documented CVE advisories and affected version ranges for installed WordPress plugins and themes.
* Data Sent: The component type and public slug for eligible plugin, theme, or core lookups.
* When: Disabled by default. Runs only during vulnerability lookups when both the WPVulnerability feature and its Privacy channel are explicitly enabled.
* Publisher terms: https://www.robotstxt.es/legal/
* API data license: https://www.wpvulnerability.com/license/
* Privacy Policy: https://www.wpvulnerability.com/privacy/

20. CISA Known Exploited Vulnerabilities Catalog
* Service: Cybersecurity and Infrastructure Security Agency (https://www.cisa.gov/known-exploited-vulnerabilities-catalog).
* Purpose: Supplies a public catalog for local vulnerability matching.
* Data Sent: Requests for the public catalog.
* When: During an enabled catalog refresh with Strict Local Mode off and permission for public CVE feeds.
* Catalog license: https://www.cisa.gov/sites/default/files/licenses/kev/license.txt
* Privacy Policy: https://www.cisa.gov/privacy-policy

21. Official Crawler IP Feeds (Google, Bing, Apple, DuckDuckGo, OpenAI, Perplexity, Mojeek) (Optional)
* Service: Public verified crawler IP JSON feeds published by Google (`googlebot.json`, `special-crawlers.json`), Microsoft Bing (`bingbot.json`), Apple (`applebot.json`), DuckDuckGo (`duckduckbot.json`, `duckassistbot.json`), OpenAI (`searchbot.json` / `gptbot.json`), Perplexity (`perplexitybot.json`), and Mojeek (`mojeekbot.json`).
* Purpose: Verify search and AI crawler addresses locally.
* Data Sent: Standard outbound HTTPS GET requests to fetch public JSON IP range files. No site visitor data or user credentials are sent.
* When: Disabled by default. Runs only when Strict Local Mode is off and the Verified Search & AI Crawler IP Feeds channel is explicitly enabled.
* Google Terms & Privacy: https://policies.google.com/terms and https://policies.google.com/privacy (Crawler docs: https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests)
* Bing (Microsoft) Privacy & Services Agreement: https://www.microsoft.com/en-US/privacy/privacystatement and https://www.microsoft.com/en-us/servicesagreement/
* Apple Terms & Privacy: https://www.apple.com/legal/internet-services/terms/site.html and https://www.apple.com/legal/privacy/
* DuckDuckGo Terms & Privacy: https://duckduckgo.com/terms and https://duckduckgo.com/privacy
* OpenAI Terms & Privacy: https://openai.com/policies/terms-of-use/ and https://openai.com/policies/privacy-policy/
* Perplexity Terms & Privacy: https://www.perplexity.ai/en-GB/hub/legal/terms-of-service and https://www.perplexity.ai/en-GB/hub/legal/privacy-notice
* Mojeek Terms & Privacy: https://www.mojeek.com/about/terms.html and https://www.mojeek.com/about/privacy/

22. WebCare Pro Selective Intelligence CDN (Optional)
* Service: WebCare Pro Static Intelligence CDN hosted on GitHub Pages (https://webcare-intelligence.webcarepro.dev/v1/meta.json).
* Purpose: Check local plugin and theme files against signed inventory-selected hash shards.
* Privacy: The feed host can correlate bucket requests with an installation’s component inventory. The request uses a fixed product User-Agent. Strict Local Mode uses bundled data and signed local imports.
* Data Sent: HTTPS GET requests for public `meta.json` and 3-character hex prefix shard files (`000.dat` through `fff.dat`). Exact plugin or theme slugs and installed version numbers are never transmitted in request URLs.
* When: Disabled by default under Strict Local Mode. Runs only when the administrator explicitly enables the Selective Stack Hash Intelligence channel in Privacy settings (on manual sync, weekly refresh, or background refresh after plugin or theme updates).
* GitHub Pages Terms of Service: https://docs.github.com/en/site-policy/github-terms/github-terms-of-service
* GitHub Privacy Statement: https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement

23. WebCare Pro signed CVE advisory snapshot (optional)
* Service: GitHub repository https://github.com/WebCarePro/webcare-pro-security (branch `advisory-feed`, file `advisory-snapshot.json` via `raw.githubusercontent.com`). Currently unpublished until the first signed snapshot is released; remote refreshes remain unavailable until it is published and a trusted signing key is configured.
* Purpose: Download one signed advisory file for local matching. This request is independent of the selective hash service.
* Data sent: The same public file path for every installation, a product user agent and, when available, cache validators from prior responses. GitHub receives the server network address. No installed component names, versions, visitor data or site URL are included in the request payload.
* When: A manual refresh in the admin or WP-CLI requires Strict Local Mode off, the public CVE bulk feed permission and a trusted signing key. No GitHub account is needed. Turn off the bulk feed permission or enable Strict Local Mode to stop future downloads. Previously imported data remains local. GitHub controls retention of its request logs.
* Terms: https://docs.github.com/en/site-policy/github-terms/github-terms-of-service
* Privacy: https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement

== Source Code & Build ==

The public repository contains the unminified TypeScript, React and CSS sources in `src/`, along with `webpack.config.js` and the build scripts. The plugin ZIP includes the compiled admin application. The plugin is licensed under GPLv2 or later.

https://github.com/WebCarePro/webcare-pro-security

To build the plugin from the repository, follow these steps.

1. Install Node.js and npm. This build was tested with Node.js 26.14.0 and npm 11.21.3.
2. Run `npm ci` in the repository root to install the locked dependencies.
3. Run `npm run build` to check strict TypeScript and generate `build/admin.js`, on-demand scripts, stylesheets and WordPress asset metadata.
4. Run `npm run package` to generate the integrity manifest and `webcare-pro-security.zip`. Deploy all files from the same package.

== Changelog ==
= 0.0.1 =
* Initial 0.0.1 pre-release baseline for single-site WordPress 7.0-7.2 and PHP 8.3+ (64-bit Linux, OpenSSL 3.0+, libsodium).

