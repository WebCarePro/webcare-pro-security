# WebCare Pro Security & Firewall

<p align="center">
  <img src="https://webcarepro.dev/icon-192.png" alt="WebCare Pro Logo" width="180" onerror="this.style.display='none'"/>
</p>

<p align="center">
  <strong>Enterprise-Grade WordPress Malware Detection, Web Application Firewall (WAF), Core Integrity Auditing & Forensic Threat Intelligence</strong>
</p>

<p align="center">
  <a href="https://wordpress.org/"><img src="https://img.shields.io/badge/WordPress-7.0%2B-blue.svg?logo=wordpress" alt="WordPress Version"/></a>
  <a href="https://www.php.net/"><img src="https://img.shields.io/badge/PHP-8.3%2B-777BB4.svg?logo=php" alt="PHP Version"/></a>
  <a href="https://react.dev/"><img src="https://img.shields.io/badge/Frontend-React%2018%20%2B%20TypeScript-61DAFB.svg?logo=react" alt="React 18"/></a>
  <a href="https://github.com/WebCarePro/webcare-pro-security/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-GPLv2%2B-green.svg" alt="License"/></a>
  <a href="https://www.upwork.com/freelancers/~0162afa9a578170c67"><img src="https://img.shields.io/badge/Upwork-Top%20Rated%20Plus%20★%20100%25%20JSS-14A800.svg?logo=upwork" alt="Upwork Top Rated Plus"/></a>
  <a href="https://github.com/WebCarePro/webcare-pro-security"><img src="https://img.shields.io/badge/Release-v0.0.1-orange.svg" alt="Release Version"/></a>
  <a href="https://github.com/WebCarePro/webcare-pro-security"><img src="https://img.shields.io/badge/Status-Public%20Beta%20%7C%20Active%20Dev-blue?style=flat&logo=git" alt="Status"/></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/Security-Policy%20%26%20Disclosure-blue.svg?logo=securityscorecard" alt="Security Policy"/></a>
  <a href="#16-model-context-protocol-mcp-agentic-ai-secops-automation"><img src="https://img.shields.io/badge/Agentic-Model%20Context%20Protocol%20(MCP)-purple.svg?logo=anthropic" alt="MCP Ready"/></a>
  <a href="#-featured-spotlight-cryptographic-secret-vault--database-encryption-at-rest"><img src="https://img.shields.io/badge/Security-AES--256--GCM%20AEAD%20Vault-blueviolet.svg?logo=securityscorecard&logoColor=white" alt="Cryptographic Secret Vault"/></a>
</p>

> Current release metadata: `{"version": "0.0.1"}`

---

## 🛡️ Overview

**WebCare Pro Security & Firewall** is a modern, high-performance WordPress security, malware detection, and forensic auditing plugin engineered by **[Mir Alamin](https://www.upwork.com/freelancers/~0162afa9a578170c67)** ([WebCare Pro](https://webcarepro.dev)). 

> [!NOTE]
> **Supported platform.** Single-site WordPress 7.0+ with PHP 8.3+.
> WebCare Pro Security & Firewall is developed by Mir Alamin. WordPress Multisite activation and runtime are blocked.

The WordPress dashboard brings together malware findings, file integrity, firewall events, authentication, and scan health. Large scans run in batches that can hand work to a background worker.

For a fresh installation, ask the host to provide a site-specific writable directory outside every served root and set `WEBCARE_WAF_STORAGE_DIR` before activation. Without this setting, the scanner can create an owner-only `.webcare-scans-*` folder beside the document root for its queues and reports when the parent belongs to the site owner and permits private writes. Back up that folder with WordPress. This does not relocate the main vault. If startup pauses, check directory ownership, available space and PHP path restrictions. Keep Strict Local Mode enabled. Avoid changing the storage location on an existing installation or during a scan.

When WordPress occupies the document root and the default vault is under uploads, rate limits can use a separate `.webcare-rate-*` folder beside the site. PHP needs permission to create this private folder, and the parent must prevent group and public writes. The folder requires mode `0700`. APCu can handle login counters, but catalog counters still require private files. If the login page returns HTTP 429 on the first visit, keep your recovery session open and ask your host to check private storage before enabling enforcement on another site.

---

## 🔐 Featured Spotlight: Cryptographic Secret Vault & Database Encryption at Rest

> [!IMPORTANT]
> **Zero Plaintext Credentials in Database or SQL Backups with Authenticated AEAD Encryption.**  
> Unlike typical WordPress security plugins that store third-party API keys and incoming webhooks as raw plaintext inside `wp_options`, WebCare Pro Security & Firewall implements a dedicated **Enterprise AES-256-GCM Authenticated Cryptographic Secret Vault**. Every webhook URL, Cloudflare API token, AI key, and 2FA user secret is encrypted at rest using modern Authenticated Encryption with Associated Data (AEAD), 128-bit integrity authentication tags, randomized 12-byte initialization vectors (`random_bytes(12)`), and dynamic 256-bit key derivation with optional server-level `WEBCARE_VAULT_KEY` environment isolation.

### 🛡️ How the Cryptographic Secret Vault Protects Your Infrastructure:

| Security Dimension | Standard WordPress Plugins | WebCare Pro Security Vault |
|:---|:---|:---|
| **Database Storage (`wp_options`)** | ❌ Plaintext strings visible to anyone with database access | ✅ **AES-256-GCM Authenticated Ciphertext** (`webcare_gcm:...`) |
| **Tamper & Bit-Flip Resistance** | ❌ None (or vulnerable to CBC padding oracle attacks) | ✅ **128-bit Cryptographic Authentication Tag** (tampering rejected immediately) |
| **SQL Dumps & Database Backups** | ❌ Secrets exposed in plain text if backup files are compromised | ✅ **Completely unreadable encrypted strings** |
| **phpMyAdmin & SQLi Exposure** | ❌ Scraped easily via unauthorized database queries | ✅ **Zero plaintext credential leakage** |
| **Encryption Keys & Salting** | ❌ Static hardcoded strings or unencrypted options | ✅ **Derived from WP Salts (`AUTH_KEY`, `AUTH_SALT`, `SECURE_AUTH_KEY`) or dedicated `WEBCARE_VAULT_KEY`** |
| **Key Isolation (DevOps)** | ❌ Tied solely to database or webroot | ✅ **Supports isolated `WEBCARE_VAULT_KEY` in server environment outside webroot** |
| **Initialization Vectors (IV)** | ❌ Static or reused IV vectors | ✅ **Cryptographically random 12-byte IV generated per record** |
| **Decryption Lifecycle** | Depends on implementation | The settings API decrypts supported credentials for internal use. The webhook queue stores only a destination fingerprint and event metadata. |
| **Admin UI Visibility** | ❌ Plaintext input fields or visible strings | ✅ **Auto-masked bullet placeholders (`••••••••`) with 1-click eye toggle** |

---

## 🌟 Top Core Features & Architectural Highlights

The highlights below summarize the plugin. See [features.md](features.md) for the detailed feature catalog.

### 1. 📊 Executive Cyber Command Center & React 18 SOC Cockpit
- **Dynamic Security Health Score:** High-precision circular SVG meter displaying your live security posture (0–100%) and letter grade (A+ through F).
- **3-Pillar Threat Metrics:** Real-time summary cubes categorizing threats into Critical Exploits, Code Drift/FIM, and Software CVEs with 1-click filtering.
- **Dual Interface Modes:** Seamlessly switch between **Essential Mode** (streamlined, distraction-free protection for site owners) and **Advanced SOC Mode** (deep telemetry, AST dumps, and MCP controls for sysadmins).

### 2. Streaming Malware Detection, Local Scoring & Selective Stack Intelligence
- **Zero-MySQL resumable scans & `WCPSCAN3` incremental index.** Files, uploads, and database checkpoints run on SQLite/NDJSON Vault storage with zero custom MySQL tables and an HMAC-sealed `WCPSCAN3` incremental binary scan index.
- **Local risk scoring.** The scanner uses built-in scoring and deterministic file checks. It can use an offline tree model when its Ed25519 signature, structure and feature contract pass validation. The bundled model lacks the required `wcp_gbdt_v1.1` contract, so the scanner skips it. Scanning works without a model download.
- **Selective Intelligence Sync.** Bundled intelligence and signed local imports work in Strict Local Mode. With separate consent, the plugin asks the feed host for buckets derived from installed components. A request pattern can reveal information about the site’s inventory. The plugin verifies a signed shard digest index before activating a generation.

### 3. 🛡️ Context-Adaptive Firewall (CAF 2.0), Runtime SQL RASP & Modular Evaluators
- **Stack-aware firewall.** The compiled site profile and request route determine which evaluators run. Core request checks also cover sites without a recognized integration.
- **Affiliate Ecosystem Shield & Click-Fraud Armor (Rule #43):** Auto-detects AffiliateWP (and official add-ons), SliceWP, Solid Affiliate, Easy Affiliate, Ultimate Affiliate Pro, and YITH WooCommerce Affiliates — throttling referral click-floods, inspecting `?ref=` / `?aff=` / `?sld=` payloads, verifying Direct Link referers, and blocking disposable affiliate registration emails without loading when inactive.
- **Runtime SQL inspection.** The SQL guard normalizes comments before inspection and uses an internal query guard for the plugin’s own database work.
- **Progressive enforcement.** A confirmed exploit can be blocked immediately. Automatic IP bans require three distinct confirmed incidents within 15 minutes on eligible sites, with a maximum one-hour duration. Commerce and membership sites use scoped enforcement.
- **Scoped compatibility controls.** Route-aware rules handle recognized WordPress, commerce, and affiliate flows. Review an exact rule before applying an allowlist or using developer policy controls.

### 4. 🧠 2026 Advanced Smart Rules Suite (Rules #48–#54) & Perimeter Armor
- **Query Smuggling & Method Override Guard (Rule #48):** Normalizes `?rest_route=` query routing across WAF engines and blocks unauthenticated HTTP method overrides (`_method=DELETE`, `X-HTTP-Method-Override`).
- **Auth Array Type-Confusion Trap (Rule #49):** Intercepts non-scalar array submissions (`user_login[]=admin`, `pwd[]=`, `key[]=`) to prevent PHP 8+ `TypeError` crashes and auth bypasses.
- **Unauthenticated Gadget Chain Defense (Rule #50):** Detects unauthenticated shortcode parse requests and serialized callable gadgets (`["System", "exec"]`) targeting builder RCE chains.
- **WordPress 7.0+ Interactivity & Block Bindings Shield (Rule #51):** Guards `data-wp-*` directives against prototype pollution and sanitizes block bindings to sensitive metadata.
- **Payment callbacks.** The firewall distinguishes supported callback routes from storefront forms. The payment integration retains responsibility for validating its signature and processing the event.
- **Sensitive file and log protection.** Recognized probes can be blocked at request time. The automatic ban policy determines any later IP-wide action.
- **Decompressed `.svgz` Polyglot Upload Trap (Rule #54):** In-memory `gzdecode()` inspection stopping compressed webshells, XML entity bombs, and polyglot images before filesystem write.

### 5. 🛒 High-Traffic WooCommerce Anti-Fraud & Store API Protection
- **Payment failure accounting.** Uses order context where available for asynchronous payment status changes so a provider callback does not count as a shopper’s request.
- **Checkout velocity deduplication.** Deduplicates payment-failure events so repeated processing of the same attempt contributes less noise to enforcement.
- **WooCommerce Block Checkout & Store API Security:** Protects `/wp-json/wc/store/v1/checkout`, `/apply-coupon`, and `/products` scraping with full batch request inspection.
- **Coupon velocity.** Active cart context informs coupon enforcement. The configured threshold and window determine when the cooldown applies.
- **Input-aware signatures.** Storefront prose, order notes, and localized raster filenames receive narrower checks. Browser headers and reputation alone do not establish a confirmed attack.

### 6. Optional Cloudflare Edge Protection
- **Free planner.** Open the Cloudflare Free planner on the dashboard. The Cloudflare tab in Settings also lets you check capacity. Opening that tab reads the saved settings locally. Start by reviewing Smart Tiered Cache and the existing public asset cache hit rate. The planner shows local suggestions for seven rule groups and never publishes a change. With the Cloudflare channel and a saved token enabled, use **Check capacity with Cloudflare** for one group or run `wp webcare edge capacity cache`. A missing rule list leaves the count unknown. Cache bypass filters help protect private sessions and can increase origin traffic.
- **Combined Free deployment.** Use `wp webcare edge preview` offline. Configure consent, the zone, the origin secret and storage outside the web root before `wp webcare edge preflight`. Review the zone-wide login limit and planned changes before running `wp webcare edge deploy`. Use `wp webcare edge rollback` to undo the last recorded deployment. If a rule has changed independently, review it before retrying. Keep local protection enabled.
- **Managed rule consolidation.** The integration groups edge checks to fit within available plan and zone capacity. Review the proposed rules alongside your existing configuration before deployment.
- **Automattic Jetpack Smart Pass:** Intelligently routes `/xmlrpc.php` to origin so verified Automattic Jetpack sync works seamlessly while dropping malicious brute-force attempts.
- **Asynchronous ban synchronization.** Eligible bans queue for Cloudflare when enabled. WAF Logs distinguish local enforcement, queued changes, and confirmed edge synchronization.
- **Unban synchronization.** The integration can remove matching edge entries after a local unban. Check the synchronization status to confirm removal.

### 7. 🪝 In-Memory RASP Hook Firewalls & Privilege Escalation Traps
- **Core Option Tampering Guard:** Intercepts unauthenticated runtime tampering targeting `admin_email`, `users_can_register`, `default_role`, `siteurl`, `home`, and `active_plugins`.
- **Privilege Escalation Interceptor:** Immediately blocks unauthorized attempts to promote users to `administrator` or `editor` roles without `manage_options` capability.
- **Unauthorized Admin Registration Trap:** Detects guest registration workflows attempting to birth accounts with administrative roles and forces demotion to subscriber.
- **Direct User Meta Privilege Trap:** Traps raw SQL or REST metadata injections targeting `wp_capabilities`, `wp_user_level`, or `_application_passwords`.
- **Plugin Check.** The packaged plugin is checked in a single-site WordPress environment for applicable directory requirements.

### 8. File review and recovery
- Compare a finding with a trusted reference, save a backup and open the relevant WordPress screen to reinstall core, a plugin or a theme. Scan again to confirm the outcome.
- Direct repairs and rollbacks are restricted to eligible data files. Debugging settings remain under the control of the site owner and host.

For automatic webhook alerts, set `WEBCARE_WAF_STORAGE_DIR` to a private writable location outside the web root. Enable the webhook privacy channel, destination and event. Revoking consent or changing the destination cancels pending delivery on the next worker run.

### 9. 🔐 Enterprise Cryptographic Secret Vault (AES-256-GCM AEAD)
- **Zero Plaintext Credentials in Database:** All API tokens (Cloudflare, AI keys, webhooks, 2FA secrets) are encrypted at rest with military-grade AES-256-GCM AEAD encryption.
- **Tamper-Evident Authentication Tags:** 128-bit authentication tags and unique 12-byte initialization vectors per record protect against bit-flipping and database dumps.
- **Two-Phase Key Rotation:** Zero-downtime state machine for rotating master encryption keys with isolated `WEBCARE_VAULT_KEY` server environment variable support.

### 10. 🤖 2026 AI-Era Threat Defense & Autonomous Ghost Canaries
- **Ghost Admin Canary User Tripwire:** Provisions a dormant, invisible `webcare_canary_admin` in `wp_users` with an impossible password hash to catch database dump leaks.
- **Database honey-tokens.** Decoy reads and canary activity can generate incidents. The shared IP-ban policy governs any automatic ban.
- **AI Prompt-Injection & Jailbreak Guard:** Strips invisible Unicode steganography and ChatML/LLaMA delimiter escapes from comments, reviews, and WooCommerce order notes.
- **AI SEO & GEO Shield:** Monitors `/llms.txt` feeds against cryptographic baselines and detects transparent CSS text cloaking and JSON-LD schema toll-fraud.

### 11. 🔑 Zero-Trust Identity, WebAuthn Biometrics & Step-Up 2FA
- **WebAuthn passkeys.** Supported platform authenticators and security keys provide phishing-resistant authentication.
- **TOTP and privileged accounts.** Administrators can configure 2FA requirements. Privilege checks consider effective WordPress capabilities and support authenticator apps.
- **REST Application Password Shield:** Mandatory Step-Up 2FA on `authorize-application.php` blocks 1-click token consent phishing traps.

### 12. 🔒 Dual-Layer AEAD Session Sentinel & 30-Day Forensic Retention
- **Dual-Layer Authenticated Encryption:** Encrypts administrator session records and complete IP access histories across both WordPress user meta and an isolated, HMAC-sealed `.wcpvault` file.
- **Account-Based Consolidation:** Consolidates multiple active sessions and connected devices per administrator account with collapsible device cards.
- **30-Day Forensic Retention Invariant:** Prevents deletion of active and recently active sessions (<30 days) to protect historical audit trails against tamper and premature purging.

### 13. 🌐 Outbound Egress & SSRF Perimeter Shield with Core Loopback Parity
- **Deep Egress Filtering:** Intercepts outbound cURL and socket connections, blocking internal service ports (MySQL 3306, Redis 6379, Memcached 11211, Docker 2375) and cloud metadata (`169.254.169.254`).
- **Verified Loopback Self-Communication Parity:** Automatically permits legitimate WordPress Core self-requests (Site Health HTTPS check, Page Cache test, REST query-string validation `index.php?rest_route=...`, and `wp-cron.php`) and internal diagnostics.

### 14. ⏰ Real-Time WP-Cron Control Center & System Doctor 1-Click Fix
- **Live Engine Mode Display & 16 Managed Crons:** Displays live WP-Cron engine state (`Native` vs `DISABLE_WP_CRON`), automatically reschedules overdue jobs fresh into the future, and supports 1-click **Run Now** execution.
- **System Doctor & Plugin Compatibility Checker:** Runs infrastructure readiness checks (`PHP 8.3+`, `WP 7.0+`, `InnoDB`, `OPcache`, `WAF Vault Isolation`, `Client IP & Proxy Attribution`) and active-plugin conflict audits — with per-item **1-Click Fix** actions (including vault permission hardening, Cloudflare Proxy Trust activation, log guard hardening, and standalone 2FA switching) plus individual **Re-check** buttons.

### 15. Security Notifications and Webhooks
- **Per-event controls.** Configure notification delivery for supported scan, firewall, authentication, integrity, vulnerability, backup, and digest events.
- **DevSecOps Integrations:** Native SSRF-validated async webhook delivery to **Slack**, **Discord**, **ClickUp**, **Asana**, and custom JSON endpoints (**Zapier, Make, n8n**), synchronized seamlessly with Setup Studio.

### 16. 🧠 Model Context Protocol (MCP), Multi-Provider AI & Setup Studio
- **Setup Studio.** Choose an onboarding mode and review proposed firewall and privacy settings before applying them.
- **Multi-Provider AI Code Forensics:** Analyze suspicious files on demand via **Google Gemini**, **OpenAI**, **Anthropic Claude**, **DeepSeek**, **OpenRouter**, or **WordPress Native AI Connect**, with AES-256-GCM key vaulting.
- **MCP integration.** The optional JSON-RPC endpoint uses token scopes and read-only defaults. OAuth distinguishes pending registrations from approved clients and serializes token state changes.

---

> [!TIP]
> ### 📖 Looking for the Complete Subsystem Catalog?
> WebCare Pro Security & Firewall includes over **100 specialized security engines, evaluators, behavioral monitors, and forensic subsystems**.
>
> 👉 **[Explore the Complete Features & Architecture Catalog in `features.md`](features.md)** for exhaustive dual-level documentation (plain-English summaries for site owners + deep technical architecture for systems engineers).
---

## Compatibility and safe rollout

- **Platform.** Single-site WordPress 7.0+ with PHP 8.3+. WordPress Multisite activation and runtime are blocked.
- **Site types.** Start with the default profile on publishing and business sites. Shops, memberships, forms, builders, and headless clients can use recognized route handlers and narrowly scoped rules.
- **Before enabling broader enforcement.** Check the workflows your site uses, including guest and signed-in checkout, payment callbacks, account changes, editor saves, forms, and downloads. Use Learning mode for uncertain rules and verify behavior with the active cache and proxy configuration. Confirm support for an integration by exercising its actual workflow.
- **Optional integrations.** Enable only the outbound channels you use in Privacy settings. Cloudflare requires a separate review because requests reach edge rules before WordPress evaluates sessions.

---

## 🏢 About WebCare Pro & Mir Alamin

**[WebCare Pro](https://webcarepro.dev)** is an enterprise web and Linux server engineering practice founded in 2013 by **Mir Alamin**. I help businesses worldwide build, secure, optimize, and manage high-performance websites and servers.

- **12+ Years Enterprise Experience**: Senior Linux SysAdmin and Web Architecture background across high-traffic digital infrastructures.
- **Direct Senior Engineering**: Every architecture, server migration, malware cleanup, and speed optimization is personally designed and handled—**zero junior contractor outsourcing**.
- [View my recent projects and client feedback on Upwork](https://www.upwork.com/freelancers/~0162afa9a578170c67).
- **15-Minute Emergency SLA**: Rapid diagnostic triage when servers crash, gateways timeout, or websites suffer critical malware attacks.

### Specialized Professional Services:
1. **[Website Hack Recovery & Security](https://webcarepro.dev/services/website-hack-recovery-security)** — Rapid malware eradication, backdoor cleanup, Google blacklist delisting, and WAF configuration.
2. **[Website Speed Optimization](https://webcarepro.dev/services/website-speed-optimization)** — Sub-100ms TTFB tuning, Redis object caching, asset deferral, and 100/100 Core Web Vitals.
3. **[Linux Server Administration](https://webcarepro.dev/services/server-administration-management)** — Nginx, Apache, LiteSpeed, PHP-FPM, Docker, MySQL replication, security hardening, and Cloudflare enterprise routing.
4. **[WordPress Maintenance & Core Care](https://webcarepro.dev/services/wordpress-maintenance-service)** — 24/7 uptime monitoring, offsite encrypted backups, vulnerability patching, and staging testing.

---

## 🚀 Quick Start & Installation

### Requirements:
- **WordPress Version:** 7.0 or higher (Fully tested on WP 7.0 and 7.1)
- **PHP Version:** 8.3 or higher
- **MySQL / MariaDB:** 5.7+ / 10.3+
- **PHP Extensions:** `OpenSSL`, `cURL`, `sodium`, `json`, `mbstring`, `zip`

### Installation Steps:
1. Download `webcare-pro-security.zip` from releases or build directly from source.
2. Navigate to **Plugins > Add New > Upload Plugin** in your WordPress administration panel.
3. Select `webcare-pro-security.zip` and click **Install Now**.
4. Click **Activate Plugin**.
5. Access your new cyber command center by clicking **WebCare Pro** in your WordPress sidebar.

### Building from source

This build was verified with Node.js 26.14.0 and npm 11.21.3. The admin entry point in `build/admin.js` loads screens and panels on demand. Deploy the complete ZIP so the scripts, stylesheets and integrity manifest stay together.

```bash
# Clone the repository
git clone https://github.com/WebCarePro/webcare-pro-security.git
cd webcare-pro-security

# Install the locked dependencies
npm ci

# Check strict TypeScript without rebuilding the admin screens
npm run typecheck

# Run the type check and compile the production React build
npm run build

# Package the clean release zip for WordPress.org
npm run package
```

---

## 🆘 Locked Out? How to Unblock Yourself Immediately

If your IP address gets temporarily blocked by login rate-limiting, honeypot traps, or strict firewall inspection rules, you can instantly restore access without breaking your site using any of these 4 failsafe methods:

### Method 1: Emergency `wp-config.php` Whitelist Override (Fastest & Recommended)
Add this single line near the top of your `wp-config.php` file (above the `/* That's all, stop editing! */` comment) with your public IP address:

```php
define('WEBCAREPROSCAN_OVERRIDE_WHITELIST_IP', '203.0.113.1');
```

> [!TIP]
> You can also specify multiple comma-separated IP addresses or CIDR subnets:
> `define('WEBCAREPROSCAN_OVERRIDE_WHITELIST_IP', '203.0.113.1, 198.51.100.0/24');`  
> Keep this temporary exception as narrow as possible. Confirm access from a separate session and remove the override after recovery. An independent host firewall may still apply its own rules.

### Method 2: Emergency Firewall Bypass Constant
If you need to temporarily disable all WAF inspection rules without deactivating or deleting the plugin:

```php
define('WEBCAREPROSCAN_DISABLE_WAF', true);
```

### Method 3: Reset Login Lockouts via WP-CLI
If you have SSH/terminal access to your server, flush active login brute-force lockouts with a single command:

```bash
wp option delete webcareproscan_login_lockouts
```

### Method 4: Clear Lockout via Database (phpMyAdmin / MySQL)
Open phpMyAdmin or your MySQL client, navigate to your site's `wp_options` table, search for the option named `webcareproscan_login_lockouts`, and delete or empty that row. Access is immediately restored upon next page reload.

---

## 🔒 Security & WordPress.org Directory Compliance

WebCare Pro Security & Firewall is strictly developed in adherence to the **WordPress.org Plugin Guidelines**:
- **Recovery guidance.** WebCare Pro leaves managed code in place. Use WordPress Updates or your trusted package publisher for reinstalls.
- **Protected file storage.** Scan queues, manifests, and quarantine require verified private storage. Place them outside the document root or configure and verify server-side HTTP denial. Database backups have their own storage guard. Optional early filtering uses a [separately provisioned host launcher](scripts/host/README.md) and a signed private policy. The plugin leaves PHP startup settings unchanged.
- **Directory Traversal Defense**: All quarantine, file inspection, and backup operations enforce strict path normalization and trailing-slash boundary checks against `ABSPATH`.
- **Transparent Third-Party Services**: External API calls (official WordPress.org Checksum API, community threat feeds, and optional AI providers) are fully documented with explicit triggers, payload descriptions, and links to Terms of Service and Privacy Policies.

---

## 📬 Connect Directly with Mir Alamin

Have questions, need an emergency malware cleanup, or want to hire a certified Senior Linux SysAdmin for your website? Connect with me directly:

<p align="center">
  <a href="https://www.upwork.com/freelancers/~0162afa9a578170c67">
    <img src="https://img.shields.io/badge/Upwork-Hire%20on%20Upwork%20(Top%20Rated%20Plus)-14A800?style=for-the-badge&logo=upwork&logoColor=white" alt="Hire Mir Alamin on Upwork"/>
  </a>
  <a href="https://webcarepro.dev/">
    <img src="https://img.shields.io/badge/Website-webcarepro.dev-0284C7?style=for-the-badge&logo=googlechrome&logoColor=white" alt="WebCare Pro Website"/>
  </a>
  <a href="https://wa.me/8801322691090">
    <img src="https://img.shields.io/badge/WhatsApp-Chat%20Now-25D366?style=for-the-badge&logo=whatsapp&logoColor=white" alt="WhatsApp Direct Chat"/>
  </a>
  <a href="https://teams.live.com/l/invite/FEAI60zv48mwbIKhA?v=g1">
    <img src="https://img.shields.io/badge/Microsoft%20Teams-Live%20Meeting-6264A7?style=for-the-badge&logo=microsoftteams&logoColor=white" alt="Microsoft Teams Meeting"/>
  </a>
  <a href="mailto:hello@webcarepro.dev">
    <img src="https://img.shields.io/badge/Email-hello%40webcarepro.dev-EA4335?style=for-the-badge&logo=gmail&logoColor=white" alt="Direct Email"/>
  </a>
</p>

### Direct Contact Channels:
- [Upwork profile for Mir Alamin](https://www.upwork.com/freelancers/~0162afa9a578170c67)
- 🌐 **Official Website:** [https://webcarepro.dev](https://webcarepro.dev)
- 🚨 **Emergency Triage & Consultations:** [https://webcarepro.dev/contact](https://webcarepro.dev/contact)
- 💬 **WhatsApp / Direct Line:** [+880 1322 691090](https://wa.me/8801322691090)
- 👥 **Microsoft Teams:** [Connect on MS Teams](https://teams.live.com/l/invite/FEAI60zv48mwbIKhA?v=g1)
- 📧 **Direct Email:** [hello@webcarepro.dev](mailto:hello@webcarepro.dev)
- 🐙 **GitHub Organization:** [https://github.com/WebCarePro](https://github.com/WebCarePro)
- 📦 **Repository:** [https://github.com/WebCarePro/webcare-pro-security](https://github.com/WebCarePro/webcare-pro-security)

---

## Privacy and external services

Strict Local Mode is enabled by default for the plugin’s outbound HTTP channels. The local firewall and malware analysis work without optional external providers. DNS reputation checks require the Site DNS and TLS Diagnostics channel. Background continuation in Strict Local Mode uses local scheduling or browser batches. A site owner can enable individual channels for checksums, feeds, AI, Cloudflare, or alerts in Privacy settings. See [readme.txt](readme.txt) for destinations, purpose, and data disclosed.

WAF evidence is redacted before logging and export. Optional AI analysis applies evidence redaction before dispatch. Review each provider’s retention and processing terms before enabling its channel.

---

## 📄 License & Attribution

- **License:** Open source under the terms of the [GNU General Public License v2.0 or later (GPL-2.0-or-later)](https://www.gnu.org/licenses/gpl-2.0.html).
- **Author & Copyright:** © 2013–2026 **Mir Alamin** / **[WebCare Pro](https://webcarepro.dev)**. All rights reserved.
