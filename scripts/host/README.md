# WebCare Pro optional host launcher

The WordPress firewall runs independently. Early filtering needs an administrator who controls a dedicated PHP pool and has recovery access outside WordPress. Skip this feature on hosts that cannot provide those controls.

## Prepare a fresh site

1. Keep a copy of the previous PHP pool configuration and startup script. Test on a disposable site. If a trial build already manages a PHP prepend directive, disconnect it with that build while its files are still in place. Verify the refreshed pool before replacing or deleting the trial installation.
2. Give this site its own private, writable directory outside all document roots and uploads. Set `WEBCARE_WAF_STORAGE_DIR` to that canonical absolute directory in the site configuration. The site account must own it. Use mode 0750 or stricter. Keep the launcher and any earlier startup script in a separate host-managed directory.
3. Open **Firewall**, select **Server Security** and choose **Prepare signed policy**. Record the displayed policy path and public verification key through an authenticated admin session. Keep the policy private. It includes derived authentication material and local rule data. Do not send the file to support.
4. From the same reviewed source revision as the plugin, install a fixed copy of `scripts/host/webcare-preload.php` outside the web root, WordPress and every writable plugin directory. Verify the file against the reviewed source. Restrict writes to the hosting administrator, including writes to its parent directories. The PHP process needs read access. The WordPress ZIP excludes this host tool.

## Configure the site pool

Set the following **process environment** values in the site-specific PHP pool. The launcher reads local environment values. Never populate them from HTTP headers or request variables.

| Variable | Value |
| --- | --- |
| `WEBCARE_PRELOAD_POLICY` | Exact absolute path to the private `micro-waf-policy.dat` file |
| `WEBCARE_PRELOAD_PUBLIC_KEY` | The matching 64-character hexadecimal public key |
| `WEBCARE_PRELOAD_CHAIN` | Optional canonical absolute path to an existing trusted PHP startup script, ending in `.php` |

Configure the pool's `auto_prepend_file` to point to the fixed host copy. Retain an existing required startup script through the chain only after confirming that it can run after early filtering. If its order is mandatory, leave the original configuration in place and skip this feature. Keep the prior script readable. The launcher skips an unavailable chain target.

Reload the pool safely. Check a guest page, sign-in, the administrator dashboard and any critical store or API flows. Refresh the firewall status in a new request. A saved file alone does not confirm execution. Check the active pool and process environment if confirmation is missing. Changing the vault key or moving the site may require preparing a new policy and pinning the new public key.

## Pause and recover

The advisor's pause control affects early filtering only. For independent recovery, create an empty `.killswitch` beside the policy. A marker beside a shared launcher pauses every site using that copy. Remove the host marker only after verifying recovery. Missing, oversized, unreadable or invalid policies skip early filtering. Normal requests continue to the configured previous script and the application.

Remove the policy from WordPress or deactivate the plugin to stop early filtering. If storage is read-only or the file has changed, have the host disable the launcher and inspect the file. A stale directive still needs a readable launcher. Restore the previous server configuration first, reload the pool, allow any PHP configuration cache to expire and test a fresh request before removing the host copy. WordPress never deletes this host-managed script.

## Visitor verification

For this revision, install the matching launcher and prepare a new signed policy together. Keep independent hosting access and the previous host configuration until sign-in and scheduled work have been checked. If the web server cannot supply a verified visitor address, use hosting access for recovery. A public server address alone no longer identifies a local request.

The launcher recognizes a temporary administrator exemption only for a verified address and a matching WordPress session. A signed private registry beside the policy holds at most 128 grants. Each lasts at most 15 minutes and can be renewed while the user remains authorized. Logout, session removal, password changes and changes to administrator permissions invalidate affected grants. If the registry cannot be read or verified, normal filtering applies. For ASN rules, see the [host lookup requirements](../../features.md).

Early body inspection is bounded to 64 KiB and 256 entries including keys and values. Custom rules check JSON fields and text within that budget. When early inspection is incomplete, direct script targets remain restricted and normal WordPress routes receive a separate bounded runtime check.

Install the launcher from the same revision as the plugin and recompile the signed policy after changing proxy settings or the site certificate pin. For Cloudflare, the server must supply the expected origin secret or verify a dedicated client certificate and export the validated leaf certificate and verification status to PHP. The signed policy carries the configured certificate fingerprint. For other trusted proxies, confirm the header contract under Firewall → Rules & Presets. The optional preload pause remains separate from the runtime firewall configuration.

### Proxy and early firewall setup

For Cloudflare origin secret verification, configure the edge to overwrite `X-WebCare-Origin-Secret`. Other header names do not count as proof. Keep an independent hosting login while testing the change. Install the matching optional launcher and regenerate its signed policy together. Temporary and rule-specific exceptions are evaluated in WordPress. If a visitor cannot be identified, shared proxy addresses remain ineligible for individual privileges and automatic bans.
