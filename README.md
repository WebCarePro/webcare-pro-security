# WebCare Pro Security & Firewall

![Release](https://img.shields.io/badge/Release-v0.0.1-orange.svg)

WebCare Pro helps WordPress owners investigate suspicious changes, protect sign-ins and recover from mistakes. Mir Alamin develops the plugin. The free core runs locally without an account.

**Current build** · `0.0.1` · Fresh single-site installations only. Keep the build’s ZIP digest and a matching backup when trying a different build of this version.

## Start on a disposable site

1. Check for WordPress 7.0 or later, 64-bit PHP 8.3 or later on 64-bit Linux, OpenSSL 3 or later and the sodium extension. Multisite and network activation are unsupported.
2. Back up the database and files. Set `WEBCARE_WAF_STORAGE_DIR` to a writable directory outside all served paths. Give each installation its own directory. Keep the server secret separate from the backup and available to the web, CLI and scheduled processes.
3. Upload `webcare-pro-security.zip` through Plugins, activate it and open WebCare Pro. Choose the setup path that matches your experience. Review the detected profile and recovery options. Address exceptions are optional and take effect when saved.
4. Keep Strict Local Mode on for an offline evaluation. Run a scan, read its scope and coverage, then check sign-in, password reset, editing, forms and any checkout or membership flows.
5. Open **Settings → Plugin Conflict Checker** before changing overlapping rules. Check the age of the bundled advisory data under **Scan → Plugin & Theme Risks**. Use WordPress Updates for changes to installed software.

## Find the right screen

| What happened | Where to start |
| --- | --- |
| I need the next step | **Overview** shows what needs attention and suggests an action. **Your protections** explains your current settings. |
| I want to schedule a scan, back up my database or undo a change | Open **Quick actions** on Overview. Each shortcut opens the relevant tool for review. |
| A scan stopped or missed files | Open **Activity → Scan History**. Review the scope, checked files, incomplete checks and reason. Copy the report link to return to that run. |
| A real visitor was blocked | In **Activity**, match the time and reference. Check the local decision, application response and any confirmed edge action separately. |
| I need to change a rule | Use **Firewall**. Record the original setting and test the specific task after you change it. |
| I need to recover access | Open **Login** with an independent administrator session. Check the relevant restriction before changing it. |
| I need to undo a repair | Open **Recovery**. Preview the saved copy and compare the current target before confirming. |
| I need a service connection | Use **Settings → Privacy**, then configure the individual service. |

Use **Search tools** or press **Ctrl+K** or **⌘K** to find a tool. In Simple view, common tasks appear first. Choose **Browse all** to filter tools by page. On smaller screens, open **Menu** to see all seven pages and change views. The developer view includes Deep Diagnostics and Encryption Keys. An advanced link can be opened without permanently changing your preferred view.

## Visitor addresses and firewall recovery

Under **Firewall → Rules & Presets**, leave proxy trust off if the host already restores visitor addresses. For Cloudflare, configure an origin secret or pin a dedicated client certificate. For another proxy, enter its address and select the header only after confirming how the proxy writes it. Refresh the page and check **Settings → Site Doctor**. See the [setup and recovery notes](features.md).

Public server addresses no longer grant local firewall exceptions. If you use scheduled HTTP requests, check that WordPress cron still runs with your firewall settings. Test sign-in and scheduled tasks before relying on a network exception. Hosts using the optional early firewall should [update the launcher and prepare a matching policy](scripts/host/README.md).

## Data and recovery

Strict Local Mode is on by default. The `WEBCAREPROSCAN_STRICT_LOCAL_ONLY` lock keeps it on. Optional services require separate permissions. Review the [service disclosures](readme.txt) before enabling one. Revoking a permission stops future permitted use of that channel. Providers control copies they already received.

A database backup covers the database. Keep independent copies of the WordPress files, the private vault, the database and the original installation secret. Review the [feature guide and recovery instructions](features.md) before changing encryption keys or restoring an account.

## Build from source

Use the locked dependencies in this repository. The build compiles TypeScript and generates the admin scripts and styles.

```sh
npm ci
npm run build
npm run verify-manifests
```

Package a verified build with `npm run package`. Check the ZIP, version metadata and file manifest independently. A file digest identifies the bytes you tested. Verify the publisher signature separately when one is available.

## Support and license

Contact [Mir Alamin at WebCare Pro](https://webcarepro.dev) with the affected screen, version, time and a redacted description of what happened. Keep credentials, tokens, private paths, personal data and raw incident records out of public reports.

Copyright © 2013–2026 Mir Alamin (WebCare Pro). Licensed under [GPLv2 or later](https://www.gnu.org/licenses/gpl-2.0.html).
