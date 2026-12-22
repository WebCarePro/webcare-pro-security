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

WebCare Pro Security & Firewall by Mir Alamin helps you investigate suspicious files, review firewall activity and protect WordPress sign-ins. The free core works offline without an account. Use a single-site installation with WordPress 7.0 or newer, 64-bit Linux and PHP 8.3 or newer, OpenSSL 3 or newer and the sodium extension.

* **Overview** shows the next action and the most recent available status.
* **Scan** checks files and database content. Read the scope, coverage and incomplete checks alongside the findings. A stopped scan leaves unanswered questions.
* **Firewall** lets you review rules and events. The Cloudflare planner works locally. Provider checks and writes require separate choices.
* **Login** includes passkeys and two-factor authentication. Keep a separate way back in.
* **Activity** opens saved reports by scan. Choose which results to export.
* **Recovery** contains database backups, isolated files and saved repairs. A database export covers the database only.
* **Settings** includes Privacy and Plugin Conflict Checker.

Use the tool search to open a specific task or copy its address. The optional developer view shows more tools, including Encryption Keys and Deep Diagnostics.

== Installation ==

1. Prepare a current site backup. This build is for a fresh single-site installation. Use a disposable site when evaluating another build of the same version.
2. Ask your host to set `WEBCARE_WAF_STORAGE_DIR` to a private writable directory outside every served folder, unique to this installation. Keep the private files and original server secret backed up separately from public files. Sensitive work can pause if the directory cannot be secured.
3. Install `webcare-pro-security.zip` in WordPress Plugins, activate it and open WebCare Pro. Choose the setup path that fits your site.
4. Review the first scan and the age of the local advisory data. Test sign-in, editing, forms and any store or membership flows before changing enforcement.

The WordPress firewall works without a PHP startup script. Optional early filtering requires a separate host-managed launcher and private storage. Keep a record of the previous host configuration. Disconnect the launcher through your host before removing the files it needs.

== External Services ==

Optional features include reference file downloads, threat and advisory feeds, AI analysis, alert delivery, Cloudflare, breach checks and DNS diagnostics. These features can disclose information outside your site. Review the provider, data and trigger in the FAQ before allowing a channel. Restore Strict Local Mode or turn off the individual channel to stop future requests. This does not remove previously sent data or undo provider settings.

== Frequently Asked Questions ==

= Can I close the scanner tab? =
Yes. Leave the scan continuation task enabled. WebCare Pro saves progress and schedules work through WordPress cron. Its minute maintenance task can restore a missing scan event while the scan is still active. Strict Local Mode skips HTTP loopbacks. A scheduled time is the earliest time a step can run.

On quiet or fully cached sites, ask your host to run due WordPress cron events every minute as the same account that runs WordPress. Without visits or a server schedule, the scan may pause or time out. Reopen Scanner to check saved progress. Review coverage before relying on the report.

= Does scanning slow down my website? =
Scans run in batches. Resource use depends on site size, available memory and enabled modules. Review skipped and incomplete work in the report.

= How can I rotate the data key or undo a rotation? =
Open Recovery, then Encryption Keys in the developer view. Save a separate copy of the database, private vault and installation secret. Pause other repairs and credential edits. Preview the counts and space required, confirm rotation and keep the screen open. If interrupted, refresh status and resume. WebCare Pro reopens each listed copy before reporting verification. Check recovery before removing the temporary files. Undo remains available until you finish.

The original server secret or WordPress salts must stay available. Previous data keys remain encrypted to read historical records. Rotation does not change site salts, replace a compromised server secret or erase older keys. If the database keyring is damaged, use the protected local copy with the original secret. If both copies are lost, restore a matching backup. An administrator with server access can check the job with `wp webcare vault keys status --user=<admin>`.

= What happens when I restore a deleted account? =
Review one saved copy in Recovery under Undo & Rollback. Recovery checks that the ID, login and email are free. It recreates the core profile and eligible roles. Verify the owner before resetting their password in Users. Sessions, old login credentials, individual grants and third-party account settings stay excluded. Reassigned posts keep their current author.

= How should I interpret a scan with no findings? =
Check the requested scope, files checked, skipped items and available diagnostics. A missing report, incomplete coverage or stale advisory data cannot establish that the site is safe.

= How do I check visitor addresses? =
Open Firewall → Rules & Presets. Cloudflare visitor addresses require a matching origin secret or a dedicated client certificate pinned by the host. For a different proxy, confirm which header it writes and enter its address. Leave forwarding off if unsure. Refresh and check Site Doctor before relying on IP restrictions.

= How do I recover access if the WordPress firewall interrupts administration? =
With access to your hosting account, set WEBCAREPROSCAN_DISABLE_WAF to true in wp-config.php before WordPress loads. Remove that setting and refresh after correcting the rule. The optional host preload has independent recovery controls. Files placed in uploads cannot pause the firewall.

= Can I use Cloudflare Free Plan with this plugin? =
Cloudflare integration is optional. Open the Cloudflare Free planner in Firewall for local guidance on caching, redirects, compression, privacy, headers, custom WAF rules and rate limiting. The local preview works without a token. The Cloudflare tab in Settings loads saved preferences locally. A separate capacity check in Settings or the planner reads the selected group and makes no changes. Missing or incomplete responses mean capacity is unknown. Available rules, lists, and rate limits depend on your plan and zone configuration. Review the proposed rules before deploying them. The combined Free deployment requires a configured origin secret and an active Free zone matching the site hostname. The login limit applies across the zone. Run wp webcare edge preview offline, then wp webcare edge preflight with Cloudflare access enabled. Use wp webcare edge rollback to restore the last recorded changes while the rules still match.

= Does WebCare Pro collect analytics? =
Strict Local Mode is on by default. WebCare Pro has no author analytics. Optional services need their own permissions. Your host, WordPress and other plugins can make separate requests.

= Is WordPress Multisite supported? =
No. Use single-site WordPress.

= What if I get locked out? =
Check the event first. Local firewall blocks, sign-in cooldowns and Cloudflare rules have different owners. Use another administrator account to check the local event or ask your host for help. For a known local address block, an authorized server operator can run `wp webcare waf unblock <ip>`. Check the matching rule separately if Cloudflare is enforcing a block.

= Which optional external services can receive data? =
Strict Local Mode blocks optional outbound connections by default. To use a service, turn off Strict Local Mode, allow its Privacy channel and configure the feature. Reverse these steps to stop future requests. Hosts receive ordinary network metadata including the server address. Each provider controls its own retention. Local logs follow your retention settings.

1. WordPress.org Checksum & Core Source APIs

* **Service** · WordPress Foundation (https://api.wordpress.org/core/checksums/1.0/, https://core.svn.wordpress.org and https://downloads.wordpress.org/plugin-checksums/).
* **Purpose** · Check WordPress core and plugin integrity against official checksums and clean core reference files.
* **Data sent** · WordPress version, locale, plugin slug/version, and potentially site URL in WordPress HTTP metadata.
* **When** · Enabled integrity checks or full scans.
* **WordPress licensing** · https://wordpress.org/about/license/
* **Privacy Policy** · https://wordpress.org/about/privacy/

2. WordPress.org Subversion Repository Mirrors & Theme Downloads

* **Service** · WordPress Foundation (https://plugins.svn.wordpress.org, https://themes.svn.wordpress.org and https://downloads.wordpress.org/theme/).
* **Purpose** · Fetch original source files and official theme archives for integrity comparison.
* **Data Sent** · Plugin/theme slug, file path, and version number.
* **When** · Administrator-requested comparisons and enabled integrity checks.
* **WordPress licensing** · https://wordpress.org/about/license/
* **Privacy Policy** · https://wordpress.org/about/privacy/

3. Blocklist.de & Tor Project Exit List Threat Feeds

* **Service** · Blocklist.de (https://www.blocklist.de) and The Tor Project (https://check.torproject.org).
* **Purpose** · Update local abuse and Tor exit lists.
* **Data sent** · Public feed requests.
* **When** · Enabled manual or scheduled refreshes.
* **Blocklist.de Terms and Privacy Policy** · https://www.blocklist.de/en/terms.html
* **Tor exit-list documentation** · https://metrics.torproject.org/collector.html
* **Tor privacy notice (browser and VPN)** · https://www.torproject.org/about/privacy_policy/ It does not specify exit-list request retention.

4. OpenAI API (Optional)

* **Service** · OpenAI, LLC (https://openai.com).
* **Purpose** · AI code analysis of suspicious code snippets.
* **Data sent** · Redacted evidence, requested context, credentials and chosen model.
* **When** · The administrator selects this provider and requests AI analysis.
* **Terms of Service** · https://openai.com/policies/services-agreement/
* **Privacy Policy** · https://openai.com/policies/privacy-policy/

5. Google Gemini API (Optional)

* **Service** · Google LLC (https://ai.google.dev).
* **Purpose** · AI code analysis of suspicious code snippets.
* **Data sent** · Redacted evidence, requested context, credentials and chosen model.
* **When** · The administrator selects this provider and requests AI analysis.
* **Terms of Service** · https://aistudio.google.com/docs/terms
* **Privacy Policy** · https://policies.google.com/privacy

6. Anthropic Claude API (Optional)

* **Service** · Anthropic, PBC (https://www.anthropic.com).
* **Purpose** · AI code analysis of suspicious code snippets.
* **Data sent** · Redacted evidence, requested context, credentials and chosen model.
* **When** · The administrator selects this provider and requests AI analysis.
* **Terms of Service** · https://www.anthropic.com/legal/commercial-terms
* **Privacy Policy** · https://www.anthropic.com/legal/privacy

7. DeepSeek & OpenRouter APIs (Optional)

* **Service** · DeepSeek (https://platform.deepseek.com) and OpenRouter (https://openrouter.ai).
* **Purpose** · Alternative AI code analysis providers for suspicious code snippets and threat explanations.
* **Data sent** · Redacted evidence, requested context, credentials and chosen model.
* **When** · The administrator selects this provider and requests AI analysis.
* **DeepSeek API Terms** · https://cdn.deepseek.com/policies/en-US/deepseek-open-platform-terms-of-service.html
* **DeepSeek Terms of Use** · https://cdn.deepseek.com/policies/en-US/deepseek-terms-of-use.html
* **DeepSeek Privacy Policy** · https://cdn.deepseek.com/policies/en-US/deepseek-privacy-policy.html
* **OpenRouter Terms of Service** · https://openrouter.ai/terms
* **OpenRouter Privacy Policy** · https://openrouter.ai/privacy

For services 8 through 12, disable the webhook channel, destination or event to stop queued delivery. The plugin checks consent again before sending. Tests send a sample notification. A recipient can retain previously delivered messages. Up to 50 deliveries can wait locally. Temporary failures retry up to three total attempts. An interruption after remote acceptance may cause a duplicate.

8. Slack Webhook API (Optional)

* **Service** · Slack Technologies (https://slack.com).
* **Purpose** · Sends optional security incident notifications to the administrator's designated Slack channel.
* Notification fields include alert title and severity.
* **When** · Selected events via WP-Cron after enabling the outbound channel, destination and event, or an explicit test.
* **Terms of Service** · https://slack.com/main-services-agreement
* **Privacy Policy** · https://slack.com/trust/privacy/privacy-policy

9. Discord Webhook API (Optional)

* **Service** · Discord Inc. (https://discord.com).
* **Purpose** · Sends optional security incident notifications to the administrator's designated Discord channel.
* Notification fields include alert title and severity.
* **When** · Selected events via WP-Cron after enabling the outbound channel, destination and event, or an explicit test.
* **Terms of Service** · https://discord.com/terms
* **Privacy Policy** · https://discord.com/privacy

10. ClickUp Automation API (Optional)

* **Service** · ClickUp (https://clickup.com).
* **Purpose** · Creates automated DevSecOps tasks on critical security threats.
* Notification fields include task title, severity and event code.
* **When** · Selected events via WP-Cron after enabling the outbound channel, destination and event, or an explicit test.
* **Terms of Service** · https://clickup.com/terms
* **Privacy Policy** · https://clickup.com/terms/privacy

11. Asana API & Automations (Optional)

* **Service** · Asana Inc. (https://asana.com).
* **Purpose** · Creates automated project management tasks on security findings.
* Notification fields include task title, severity and event code.
* **When** · Selected events via WP-Cron after enabling the outbound channel, destination and event, or an explicit test.
* **Terms of Service** · https://asana.com/terms/api-terms
* **Privacy Policy** · https://asana.com/terms/privacy-statement

12. Generic Automation Webhooks (Zapier, Make.com, n8n) (Optional)

* **Service** · User-specified automation endpoints.
* **Purpose** · Dispatches structured JSON event payloads to trigger custom enterprise DevSecOps automation workflows.
* Notification fields include event code, title, severity and timestamp.
* **When** · Selected events via WP-Cron after enabling the outbound channel, destination and event, or an explicit test.

* **Zapier Terms and Privacy** · https://zapier.com/legal/terms-of-service and https://zapier.com/privacy
* **Make Terms and Privacy** · https://www.make.com/terms-and-conditions and https://www.make.com/privacy-notice
* **n8n hosted service Terms and Privacy** · https://n8n.io/legal/self-serve-terms/ and https://n8n.io/legal/privacy/

13. Cloudflare API v4 (Optional)

* **Service** · Cloudflare Inc. (https://www.cloudflare.com).
* **Purpose** · Deploys edge WAF rules, wp-login rate limiting, and IP access block rules to Cloudflare CDN, and purges edge cache.
* **Data Sent** · Configured account or zone information and authentication, managed rules, the configured origin header secret for the requested transform and eligible IP entries if separate address synchronization is enabled. The combined Free deployment does not create account lists. Review and undo managed rules before disconnecting. Disabling the channel stops new requests and leaves existing rules at Cloudflare.
* **When** · After the Cloudflare channel and integration are enabled, during requested configuration and enabled synchronization or proxy-list refreshes.
* **Capacity checks** · An administrator can request a read of zone details and one rule group from the dashboard or WP-CLI. This sends the token, zone ID and requested rule phases to Cloudflare. The planner returns counts and does not retain provider rule bodies. Cloudflare may retain request logs. Disable the Cloudflare outbound channel to stop further checks. Opening a documentation link visits Cloudflare in your browser.
* **Terms of Service** · https://www.cloudflare.com/terms/
* **Privacy Policy** · https://www.cloudflare.com/privacypolicy/

14. Have I Been Pwned API (HIBP)

* **Service** · Troy Hunt / Have I Been Pwned (https://haveibeenpwned.com).
* **Purpose** · Checks a submitted password against reported breach counts using a partial hash.
* **Data sent** · Only the first five hexadecimal characters of the SHA-1 password hash.
* **When** · Triggered during password audits or administrator login checks when HIBP Breach Shield is enabled.
* **Terms of Use** · https://haveibeenpwned.com/TermsOfUse
* **API documentation** · https://haveibeenpwned.com/API/v3
* **Privacy Policy** · https://haveibeenpwned.com/Privacy

15. NIST National Vulnerability Database (NVD)

* **Service** · National Institute of Standards and Technology (NIST) (https://nvd.nist.gov).
* **Purpose** · Queries official CVE vulnerability descriptions and severity metrics for detected WordPress core, theme, and plugin vulnerabilities.
* **Data Sent** · Public feed filters such as dates or software identifiers, or a CVE identifier for individual lookups.
* **When** · During configured feed refreshes or on-demand vulnerability lookups when the matching channel is enabled.
* **Copyright and disclaimers** · https://www.nist.gov/copyrights-disclaimers
* **Privacy Policy** · https://www.nist.gov/admr/oism/site-privacy

16. Stamparm Ipsum & Threat Intelligence Feeds

* **Service** · Stamparm Ipsum Project (https://github.com/stamparm/ipsum).
* **Purpose** · Downloads curated feeds of suspicious IP addresses and known malicious scanners to update the local firewall blocklist.
* **Data Sent** · Requests for public feed files. No site content is included in the feed request.
* **When** · Triggered on-demand or during scheduled threat intelligence sync when enabled by administrator.
* **Feed license** · https://github.com/stamparm/ipsum/blob/master/LICENSE
* **GitHub Privacy Statement (feed hosting)** · https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement

17. Spamhaus DROP (Optional Threat Intelligence Feed)

* **Service** · Spamhaus Don't Route Or Peer (DROP) public CIDR feed (https://www.spamhaus.org/blocklists/do-not-route-or-peer/).
* **Purpose** · Downloads public CIDR data for local firewall checks.
* **Data Sent** · An HTTPS GET request for the public list, without the WordPress site URL or visitor data.
* **When** · Runs only when Strict Local Mode is off and both the Threat Intelligence IP feed channel and the public CIDR feed are enabled.
* **DROP Fair Use Policy** · https://www.spamhaus.org/blocklists/drop-fair-use-policy/
* **Privacy Notice** · https://www.spamhaus.com/privacy-notice/

18. Domain Reputation & DNSBL Threat Providers (Spamhaus, SURBL, SpamCop, Barracuda) (Optional)

* **Service** · Public Domain Name System Blacklist providers (Spamhaus https://www.spamhaus.com, SURBL https://www.surbl.org, SpamCop https://www.spamcop.net and Barracuda Central https://www.barracudacentral.org).
* **Purpose** · Queries domain and host IP reputation against public DNSBL zones to alert administrators if the site domain or server IP has been blacklisted for malware or spam distribution.
* **Data Sent** · DNS queries can disclose the site domain name or resolved IP address to the configured DNS resolver and DNSBL provider.
* **When** · Disabled by default (`privacy_allow_site_diagnostics = false`). Runs only when the administrator explicitly enables Site DNS and TLS Diagnostics and Strict Local Mode is off.
* **Spamhaus Terms of Use** · https://www.spamhaus.com/terms-and-conditions/ (DNSBL Usage: https://www.spamhaus.org/blocklists/dnsbl-fair-use-policy/)
* **Spamhaus Privacy Notice** · https://www.spamhaus.com/privacy-notice/
* SURBL publishes its free query limits at https://www.surbl.org/usage-policy. A separate privacy policy for these DNS queries could not be verified. The resolver and SURBL may process the queried domain and resolver address. Leave diagnostics off if those terms are unsuitable.
* **SpamCop Policies and Disclaimers** · https://www.spamcop.net/fom-serve/cache/400.html
* **SpamCop Privacy FAQ** · https://mailsc.spamcop.net/fom-serve/cache/168.html
* **Barracuda website terms** · https://trust.barracuda.com/legal/website-terms. Confirm resolver eligibility with Barracuda Central before enabling diagnostics.
* **Barracuda privacy notice** · https://trust.barracuda.com/privacy

19. WPVulnerability API (WordPress CVE Feed)

* **Service** · WPVulnerability (https://www.wpvulnerability.net).
* **Purpose** · Queries publicly documented CVE advisories and affected version ranges for installed WordPress plugins and themes.
* **Data Sent** · The component type and public slug for eligible plugin, theme, or core lookups.
* **When** · Disabled by default. Runs only during vulnerability lookups when both the WPVulnerability feature and its Privacy channel are explicitly enabled.
* **Publisher terms** · https://www.robotstxt.es/legal/
* **API data license** · https://www.wpvulnerability.com/license/
* **Privacy Policy** · https://www.wpvulnerability.com/privacy/

20. CISA Known Exploited Vulnerabilities Catalog

* **Service** · Cybersecurity and Infrastructure Security Agency (https://www.cisa.gov/known-exploited-vulnerabilities-catalog).
* **Purpose** · Supplies a public catalog for local vulnerability matching.
* **Data Sent** · Requests for the public catalog.
* **When** · During an enabled catalog refresh with Strict Local Mode off and permission for public CVE feeds.
* **Catalog license** · https://www.cisa.gov/sites/default/files/licenses/kev/license.txt
* **Privacy Policy** · https://www.cisa.gov/privacy-policy

21. Official Crawler IP Feeds (Google, Bing, Apple, DuckDuckGo, OpenAI, Perplexity, Mojeek) (Optional)

* **Service** · Public verified crawler IP JSON feeds published by Google (`googlebot.json`, `special-crawlers.json`), Microsoft Bing (`bingbot.json`), Apple (`applebot.json`), DuckDuckGo (`duckduckbot.json`, `duckassistbot.json`), OpenAI (`searchbot.json` / `gptbot.json`), Perplexity (`perplexitybot.json`), and Mojeek (`mojeekbot.json`).
* **Purpose** · Verify search and AI crawler addresses locally.
* **Data Sent** · Standard outbound HTTPS GET requests to fetch public JSON IP range files. No site visitor data or user credentials are sent.
* **When** · Disabled by default. Runs only when Strict Local Mode is off and the Verified Search & AI Crawler IP Feeds channel is explicitly enabled.
* **Google Terms & Privacy** · https://policies.google.com/terms and https://policies.google.com/privacy (Crawler docs: https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests)
* **Bing (Microsoft) Privacy & Services Agreement** · https://www.microsoft.com/en-US/privacy/privacystatement and https://www.microsoft.com/en-us/servicesagreement/
* **Apple Terms & Privacy** · https://www.apple.com/legal/internet-services/terms/site.html and https://www.apple.com/legal/privacy/
* **DuckDuckGo Terms & Privacy** · https://duckduckgo.com/terms and https://duckduckgo.com/privacy
* **OpenAI Terms & Privacy** · https://openai.com/policies/terms-of-use/ and https://openai.com/policies/privacy-policy/
* **Perplexity Terms & Privacy** · https://www.perplexity.ai/en-GB/hub/legal/terms-of-service and https://www.perplexity.ai/en-GB/hub/legal/privacy-notice
* **Mojeek Terms & Privacy** · https://www.mojeek.com/about/terms.html and https://www.mojeek.com/about/privacy/

22. WebCare Pro Selective Intelligence CDN (Optional)

* **Service** · WebCare Pro Static Intelligence CDN hosted on GitHub Pages (https://webcare-intelligence.webcarepro.dev/v1/meta.json).
* **Purpose** · Check local plugin and theme files against signed inventory-selected hash shards.
* **Privacy** · The feed host can correlate bucket requests with an installation’s component inventory. The request uses a fixed product User-Agent. Strict Local Mode uses bundled data and signed local imports.
* **Data Sent** · HTTPS GET requests for public `meta.json` and 3-character hex prefix shard files (`000.dat` through `fff.dat`). Exact plugin or theme slugs and installed version numbers are never transmitted in request URLs.
* **When** · Disabled by default under Strict Local Mode. Runs only when the administrator explicitly enables the Selective Stack Hash Intelligence channel in Privacy settings (on manual sync, weekly refresh, or background refresh after plugin or theme updates).
* **GitHub Pages Terms of Service** · https://docs.github.com/en/site-policy/github-terms/github-terms-of-service
* **GitHub Privacy Statement** · https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement

23. WebCare Pro signed CVE advisory snapshot (optional)

* **Service** · GitHub repository https://github.com/WebCarePro/webcare-pro-security (branch `advisory-feed`, file `advisory-snapshot.json` via `raw.githubusercontent.com`). Refresh requires a published signed file and a trusted signing key.
* **Purpose** · Download one signed advisory file for local matching. This request is independent of the selective hash service.
* **Data sent** · The same public file path for every installation, a product user agent and, when available, cache validators from prior responses. GitHub receives the server network address. No installed component names, versions, visitor data or site URL are included in the request payload.
* **When** · A manual refresh in the admin or WP-CLI requires Strict Local Mode off, the public CVE bulk feed permission and a trusted signing key. No GitHub account is needed. Turn off the bulk feed permission or enable Strict Local Mode to stop future downloads. Previously imported data remains local. GitHub controls retention of its request logs.
* **Terms** · https://docs.github.com/en/site-policy/github-terms/github-terms-of-service
* **Privacy** · https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement

24. Visitor DNS Verification (optional)

* **Purpose** · Check a visitor's hostname or the network number (ASN) used by a targeted allowlist. A local host-provided ASN match needs no external lookup.
* **Data sent** · The system DNS resolver and Team Cymru's origin.asn.cymru.com service may receive a public IPv4 address in a DNS query during an allowlist check. Resolvers and services may retain query records and timestamps.
* **When** · During a request that needs verification, only with Visitor DNS Verification enabled and Strict Local Mode off. Disable the channel or restore Strict Local Mode to stop future queries. This does not delete provider records.
* **Service** · https://www.team-cymru.com/ip-asn-mapping

== Source Code & Build ==

The repository at https://github.com/WebCarePro/webcare-pro-security contains TypeScript, React, CSS and the build scripts. Run `npm ci` and `npm run build` with the locked dependencies. Run `npm run verify-manifests` to check version consistency. The release package is created by `npm run package` after verification.

== Changelog ==
= 0.0.1 =
* Added shared navigation and report links, scan coverage details, setup acknowledgements, scoped privacy choices and verified local recovery steps.
