# Security Policy & Vulnerability Disclosure

**WebCare Pro Security & Firewall** is designed, engineered, and maintained by **Mir Alamin** ([WebCare Pro](https://webcarepro.dev)), an individual solo Linux SysAdmin and Senior WordPress Security Engineer. 

Security integrity and responsible disclosure are paramount. If you discover a security vulnerability or potential risk within this plugin or its runtime engines, please follow this policy to report it responsibly.

---

## Supported Versions

WebCare Pro Security & Firewall is maintained through active continuous delivery. Enhancements, security updates, and performance optimizations are rolled directly into the latest release line.

| Version | Status | Maintenance Policy |
|:---|:---:|:---|
| **0.0.1 (Active Pre-Release — Single-Site WP 7.0–7.2 / PHP 8.3+ 64-bit Linux, OpenSSL 3.0+, libsodium)** | ✅ Active | Actively maintained with continuous features, security hardening, and regular engine updates |
| **Prior Releases** | 🔄 Upgrade Recommended | Feature-complete. Upgrading to the latest active release ensures access to current threat intelligence signatures and performance enhancements |

---

## Reporting a Vulnerability

> [!IMPORTANT]
> **Please do NOT report security vulnerabilities via public GitHub issues, discussions, or community forums.**  
> Public disclosure before an investigation and patch can put active production sites at risk.

To report a vulnerability directly and privately to Mir Alamin:

1. **GitHub Private Vulnerability Reporting (Recommended):** Submit a confidential advisory directly via [GitHub Security Advisories](https://github.com/WebCarePro/webcare-pro-security/security/advisories/new).
2. **Email:** Send full technical details to **`hello@webcarepro.dev`**.
3. **Direct WhatsApp Channel:** For direct 1-on-1 security coordination, connect via WhatsApp:  
   👉 [**+880 1322-691090** (Click to start chat with prebuilt message)](https://wa.me/8801322691090?text=Hello%20Mir%20Alamin,%20I%20am%20reporting%20a%20security%20vulnerability%20regarding%20WebCare%20Pro%20Security)
4. **Microsoft Teams:** Connect directly via MS Teams:  
   👉 [**Join Mir Alamin on Microsoft Teams**](https://teams.live.com/l/invite/FEAI60zv48mwbIKhA?v=g1)
5. **Subject Line:** `[Vulnerability Report] WebCare Pro Security - <Brief Description>`
6. **Report Contents:**
   - Detailed description of the vulnerability and its potential impact.
   - Exact steps or proof-of-concept (PoC) code to reproduce the issue in a standard environment.
   - Affected file(s), function(s), or REST API endpoint(s).
   - WordPress and PHP version used during testing.
   - Any suggested remediations or virtual patches (if available).

---

## Responsible Disclosure & Response SLA

As an independent solo security engineer, I treat valid security disclosures with the highest priority:

- **Initial Acknowledgment:** Within **24 to 48 hours** of receiving your report.
- **Triage & Validation:** Within **3 business days** to verify reproducibility and scope the blast radius.
- **Remediation & Patch Release:** Critical vulnerabilities are patched, tested, and published to GitHub within **5 to 7 business days** (or sooner depending on severity).
- **Public Disclosure / Advisory:** Coordinated with the reporter after a patched release is published and available for users to update.

---

## Defensive Architecture & Safety Principles

WebCare Pro Security & Firewall is engineered with defensive architectural principles to minimize attack surfaces:

1. **CrashGuard Circuit Breaker (`CrashGuard.php`):** Unhandled internal errors, TypeErrors, or fatal exceptions are trapped in an early Safe Mode envelope, preventing host fatal crashes or administrative lockouts.
2. **Cryptographic Secret Vault & Zero-MySQL Storage (`SecretVault.php`, `SqliteVault.php`, `GuardedRingBuffer.php`):** Sensitive webhook URLs, Cloudflare API tokens, AI keys, and 2FA secrets are encrypted at rest with AES-256-GCM AEAD and isolated BLAKE2b derived subkeys, while WAF logs, scan state, and telemetry run with zero custom MySQL tables.
3. **Preload Micro-WAF Protection (`MicroWafCompiler.php`):** Standalone early request inspection compiles into `wp-content/webcare-waf` (`0600`) with rotated HMAC subkeys and `try/catch` isolation before WordPress core boots.
4. **Strict Local Mode & `PrivacyGateway` (`PrivacyGateway.php`):** Strict Local Mode is enabled by default with zero outbound HTTP calls or telemetry. Every external channel requires explicit opt-in and passes through strict HTTPS host-allowlisted, redirect-disabled `PrivacyGateway` checks.
5. **Offline Ed25519 Selective Stack Intelligence & 32-Tree Monotonic GBDT (`QuorumScorer.php`, `SelectiveIntelSync.php`, `StackManifestVerifier.php`):** Local malware triage runs a signed 36-feature scope-isolated 32-tree Monotonic GBDT and 64-bit `PHP-Scoper` AST skeleton filter (`WCPSKEL1`). When opted in, `k`-anonymous 3-hex prefix shards (`WCPSHRD1` / `WCPPKG1`) verify installed plugins and themes against dual offline Ed25519 signatures and seal a path-bound `WCPSITE1` local manifest with BLAKE2b-256 without transmitting exact slugs or versions in URLs.

---

## Recognition & Attribution

Responsible researchers and community engineers who report verified vulnerabilities will be gratefully credited in the release notes (`changelog.txt`), `README.md`, and official GitHub releases.

Thank you for helping keep the WordPress ecosystem safe and secure!
