# WebCare Pro Security & Firewall

**Feature and recovery guide · 0.0.1 · Mir Alamin (WebCare Pro)**

Use this guide with the [installation notes](README.md) and [external service disclosures](readme.txt). This build targets fresh single-site installations on WordPress 7.0+, 64-bit PHP 8.3+ on 64-bit Linux, OpenSSL 3+ and sodium. Keep a separate, tested site backup before changing protection or restoring data.

## Find a task

Start in **Overview**. The seven main pages remain available in Simple and Developer views. Search by task or symptom, such as “blocked checkout”, “scan history” or “conflict”. Arrow keys move through results. Enter opens the selected tool. Escape closes the search and returns focus to its opener.

Bookmark the page address to return to a tab or section. Report links identify a local saved scan and still require permission. Keep these links private. Use Back and Forward to move through the views you visited.

| Page | Typical work | Check before you leave |
| --- | --- | --- |
| Overview | Choose a next step, continue setup or review a paused task | The status refers to the intended job and scope |
| Scan | Start a scan, investigate findings and review software advisories | Check for skipped files and incomplete engines |
| Firewall | Review rules, local traffic and optional Cloudflare controls | Confirm the saved mode, undo path and any edge status |
| Login | Manage sign-in limits, sessions, passkeys and two-factor authentication | Test recovery with an independent session |
| Activity | Review traffic, bans, administrator activity and past scans | Confirm the date, filter and affected request |
| Recovery | Inspect backups, quarantine and recorded changes | Reopen the result and test the affected workflow |
| Settings | Review conflicts, privacy, schedules and optional connections | Verify the saved choices and the last actual run |

### First setup

Choose Calm for three steps, Express for six or Developer for fourteen. A visit to a step does not record a save. A saved configuration and the start of a scan have distinct confirmations. If the connection drops, check the current job before retrying. You can also open Scanner directly.

The profile picker updates recommendations for the site. Verify checkout, renewals, login, forms and referrals that matter to you. Learning mode has a 24-hour window. Check its current setting before testing. A saved connection may still require permission and verification.

An address exception takes effect when you explicitly save it. Other people may share the address. Prefer the smallest scope and remove exceptions when the issue is resolved. Keep independent access through your hosting account. A reference shown on a block page helps locate an event and grants no access by itself.

## Scan and interpret results

Choose the smallest scope that covers the question you want to answer. Use the full scan when you need broader coverage. Core integrity, uploads, changed files, software, content and accounts involve different evidence. A scan of plugins and themes cannot establish the condition of every WordPress file or account.

* **Stopped** means the job ended before completion. The inspected part may already contain findings.
* **Incomplete or unknown coverage** means the saved evidence cannot support a complete result. Review the stated reason, storage, available memory and task scheduling.
* **No findings** applies only to the recorded scope and checks. A missing engine, unavailable collection or stale advisory feed leaves a gap.
* **Review** means inspect the evidence. A match alone cannot establish who changed a file, whether an account was used or whether a visitor was harmed.

Use **Activity → Scan History** for the saved run. The total, filtered count and displayed page answer different questions. Read the export scope before downloading. Keep the original report while investigating. A summary may include a limited sample. When results change during export, refresh the report and start the export again. Treat all exported data as private.

### Investigate one finding

1. Check the recorded path or object, category, source and current state. Compare files with a trusted copy when available.
2. If a change is expected, use the review dialog to ignore the selected finding. An eligible unchanged file may also qualify for an exact exception for 7 or 30 days.
3. Reopen the finding to review that record again. Remove future exceptions separately. A new file revision requires a new review.
4. For an unexpected change, preserve a private copy before containment. Review related findings individually. Confirm the current target before applying or undoing a repair.
5. Recheck the affected feature and run the appropriate scan again. Investigate repeated changes and the underlying cause.

### Advisory data

Plugin and theme inventory is matched locally. Check the data generation, age, source, installed release and version range. An unsupported component or missing match leaves its status uncertain. Signed offline imports allow updates without submitting the installed inventory. Keep the previous verified generation if a replacement cannot be validated. Use **WordPress Updates** to apply available software changes after taking a backup.

## Firewall and login

**Local activity** records observed events. Daily counts use UTC log partitions. A blocked request, an application response and provider enforcement are separate observations. Some requests may never reach WordPress. An address count cannot identify the number of people involved.

**Troubleshooting** starts with the time and reference from the affected request. Review the rule and route. Check for a shared address, caching and overlapping protection under **Settings → Plugin Conflict Checker**. Use the narrowest reversible change. A temporary pause has a different effect from disabling the firewall. Verify the affected operation and remove the exception or restore protection after testing.

**Optional early firewall** requires compatible hosting, private storage and a separately managed launcher. Keep the previous host configuration. Disconnect the launcher before removing its files. Disabling the WordPress plugin alone cannot undo independently configured host or edge rules.

**Account protection** directs administrators who must enroll to Login → Two-factor authentication. A temporary lockout for the same account and address also applies to passkey login. For application passwords, use the WordPress approval form. When extra confirmation is required, five failed checks trigger a five-minute wait. Keep recovery codes and an independent hosting login available.

**Visitor addresses** are configured under Firewall → Rules & Presets. Keep an independent hosting login available. If the server already restores the visitor address, leave header trust off. For Cloudflare, overwrite `X-WebCare-Origin-Secret` at the edge with a long, random, site-specific value and save the same value in the plugin. Avoid logging this header. With no secret, the host can instead require a dedicated zone or hostname certificate, verify it at the web server, expose the verified certificate in `SSL_CLIENT_CERT` with `SSL_CLIENT_VERIFY` set to `SUCCESS`, and pin its 64 hexadecimal SHA-256 fingerprint in `WEBCAREPROSCAN_CF_MTLS_SHA256`. Renew the pin when the certificate changes. The shared Cloudflare certificate is unsuitable. A configured secret always has to match. Automatic mode waits for proof on each request. On mode requires proof configuration before saving. Recompile the optional preload after a pin change.

**Network number (ASN) rules** require a trusted lookup. A host can set the PHP server variables `WEBCAREPROSCAN_VERIFIED_ASN` (decimal digits) and `WEBCAREPROSCAN_VERIFIED_ASN_IP` (the exact verified visitor IP) from a server-side lookup. Never copy these values from request headers. Only targeted allowlists can also use the optional Visitor DNS Verification channel for public IPv4 addresses. If the network cannot be verified, the ASN exception stays inactive. Check access from a separate session before relying on these rules.

For other proxies, select the observed header only after your host confirms the last trusted hop overwrites X-Real-IP or replaces or appends the client address to X-Forwarded-For. Never select a header forwarded unchanged. Only enter controlled proxy addresses or narrow networks. The plugin cannot determine from a header alone how the proxy created it. Refresh and check Site Doctor from a second connection. Disable forwarding to undo. For unverified proxy traffic, IP-based exemptions and MCP network access are withheld. Account and challenge limits remain active.

**Emergency access** requires hosting access. Before WordPress loads, set `define( 'WEBCAREPROSCAN_DISABLE_WAF', true );` in wp-config.php to pause the WordPress firewall. Correct the setting, remove the constant and verify access in a separate session. The dashboard reports a paused firewall or recent incomplete checks. Mandatory failures can return a temporary 503. The optional preload has independent host controls.

**MCP sign-in** is optional. Under Settings → AI Agents (MCP), save the connection setting first. For a client that uses dynamic registration, open pairing for 15 minutes, connect your client, then close pairing. Check and approve the requested access separately. Closing registration does not revoke existing tokens. Built-in callbacks match complete registered addresses. Only the native loopback callback can vary its port. A site developer may use `webcareproscan_mcp_oauth_builtin_redirect_uris` with the client ID to register a provider-confirmed, exact callback.

**Cloudflare** has a local preview. Review the zone, omitted rules and changes to owned resources. Separate permissions govern provider access and publication. Verify a queued operation with the provider before treating it as enforced. Check the local firewall independently if the provider is unavailable.

**Login** supports passkeys, two-factor authentication and session review. Enroll and test a second recovery method before requiring stronger sign-in. Protect recovery codes offline. When a legitimate user is locked out, verify identity, check the relevant local event and confirm whether a separate provider or application restriction is still active.

## Recovery

### Files, content and accounts

Use **Recovery** to preview the exact item and its saved copy. If the destination has changed, compare it with a trusted backup before continuing. A database export covers database data only. Restore full-site backups on a separate test installation first.

| Item | What to verify |
| --- | --- |
| Quarantined file | Check original path, file identity and destination. Test the restored file and dependent feature before removing the remaining backup. |
| Post, page or comment | Review the saved fields, affected record and current edit. A newer edit can stop an undo. |
| Deleted user | Require the original ID, login and email to be free. Check permission and eligibility for each saved role. Resolve any collision separately. |
| Database backup | Check session identity, completion and archive readability. Reconnect to the existing job after interruption. Preserve the source database until an independent restore succeeds. |

Restoring a deleted user recreates the saved core profile and eligible roles. The restored account requires a fresh password reset. Verify the owner and use the normal WordPress password process. Old passwords, login sessions, application passwords, individual grants and third-party profile data stay excluded. Content already transferred to another author stays with that author. Review permissions and authentication methods after recovery.

### Offline vault rotation

Rotation changes the data key used for supported local encrypted material. The installation secret remains the root of access. WebCare Pro first checks the `WEBCARE_VAULT_KEY` environment value, then the constant, then the WordPress salt material. Keep the original source available to every worker. Changing its value or the relevant salts independently can make encrypted backups unreadable.

1. Save matching copies of the database and private vault. Protect the installation secret separately. Test that the copies are readable on an isolated restore. Stop repairs, backups and credential changes during the job.
2. In Developer view, open **Recovery → Encryption Keys**. Preview the inventory and space estimate. It includes supported credential stores and encrypted copies in quarantine, file backups, transactions, surgical snapshots, remediation backups, server snapshots and file-integrity baselines.
3. Confirm the current preview. Keep the screen open while the job stages copies, publishes the new generation and verifies the saved material. If interrupted, reopen status and resume the same job.
4. At **verified**, check representative records and a restore on a disposable copy. Choose rollback before finishing if verification of your workflow fails. A changed original can stop rollback. Preserve the journal and backups while resolving the difference.
5. Finish only after accepting the result. Allow cleanup to reach **idle**. Finishing removes temporary undo material. Historical data keys remain protected so earlier records and later writes can still be read.

The inventory is bounded to 512 files and 1 GiB in total. Individual format and storage limits also apply. The keyring holds up to 128 generations. A limit or unreadable item can stop the operation. Preserve all originals and investigate the cause before retrying.

### Resume from WP-CLI

Use an authorized WordPress administrator on the same installation. Set `ADMIN` to the WordPress login, `TOKEN` to the preview token and `JOB` to the ID returned at start. Keep preview tokens, identifiers and command output private.

```sh
wp webcare vault keys status --user="$ADMIN"
wp webcare vault keys preview --user="$ADMIN"
wp webcare vault keys start --preview="$TOKEN" --user="$ADMIN"
wp webcare vault keys step --job="$JOB" --user="$ADMIN"
```

Read status after an interrupted command. Repeat `step` for the same job until verification or another decision is needed. Use `rollback` with the current job ID to cancel staging or begin undo where available. After a verified, rolled-back or cancelled result, use `finish` and continue stepping until idle.

```sh
wp webcare vault keys rollback --job="$JOB" --user="$ADMIN"
wp webcare vault keys finish --job="$JOB" --user="$ADMIN"
```

These commands represent separate decisions. Check status and complete the requested phase between them. An authorized replacement administrator can take responsibility with `claim`. When status explicitly indicates recovery is needed, `recover` uses the protected local copy and original installation secret to restore the database keyring. Check status again before resuming.

```sh
wp webcare vault keys claim --job="$JOB" --user="$ADMIN"
wp webcare vault keys recover --job="$JOB" --user="$ADMIN"
```

If the original secret is unavailable or both keyring copies are lost, stop. Restore the matching secret, database and private files from the same known-good backup. Rotation does not erase retained keys or remediate disclosure of the root secret.

## Settings and privacy

Save drafts before leaving Settings. If another window saves first, compare the saved revision and apply your changes again. Keep Strict Local Mode on to work offline. A service needs its own privacy channel and feature configuration. Before enabling a channel, read the [recipient, fields, trigger and disable instructions](readme.txt).

Email acceptance by WordPress is separate from delivery to the mailbox. Webhooks can be queued for later processing. A weekly summary describes logged events and the latest saved scan state. Use Scan History for detailed coverage. Optional AI results require your review and do not grant permission to act.

Background work depends on available scheduling and resources. On a small host start with a smaller scan scope, check free disk space and private directory access, and review deferred or incomplete work before increasing the workload.

### Proxy and early firewall setup

For Cloudflare origin secret verification, configure the edge to overwrite `X-WebCare-Origin-Secret`. Other header names do not count as proof. Keep an independent hosting login while testing the change. Install the matching optional launcher and regenerate its signed policy together. Temporary and rule-specific exceptions are evaluated in WordPress. If a visitor cannot be identified, shared proxy addresses remain ineligible for individual privileges and automatic bans.
