# Masker

A small browser extension for masking sensitive data in logs and text before pasting them into an AI chat.

Everything runs locally in the extension popup. It has no network access, no content scripts, and only the `storage` permission.

## How it works

Paste text into the popup and copy the masked result. The same value always gets the same tag, so the AI can still follow who did what:

```
<13>Oct 27 21:06:06 fw01 CEF:0|...|src=10.1.2.3 suser=CORP\jdoe dhost=srv-db01.corp.local
<13>Oct 27 21:06:06 [HOST_1] CEF:0|...|src=[IP_1] suser=[USER_1] dhost=[HOST_2]
```

When the AI answers, paste the answer into the **Unmask** tab to get the real values back. Passwords, keys and tokens stay as `[REDACTED PASSWORD]` etc. unless you turn that off in Settings.

## What it detects

- Emails, phone numbers, credit cards (Luhn), IBANs (mod-97), IPv4 and IPv6, MAC addresses, GUIDs, long hex values
- Passwords and secrets in `key=value` / JSON, API keys, JWTs, `Authorization` headers, cookies, webhook URLs, private keys
- Log fields from QRadar, CEF and Windows events: users, hosts, domains, processes, organisation names, session / request / trace IDs
- Users and hosts in free text: profile paths, `DOMAIN\user`, Windows SIDs, syslog header hosts, hosts under your internal domains or hostname prefixes
- Turkish national IDs and Azerbaijani FIN codes
- Anything you add to the custom list (people, companies, project names)

Timestamps, commands, ports and plain numbers are left alone. Person names are not detected unless they are in the custom list.

## Install

**Chrome, Brave, Edge:** open `chrome://extensions` (or `brave://extensions`), turn on Developer mode, click **Load unpacked** and pick the `masker-extension` folder.

**Firefox:** for a quick try, use `about:debugging#/runtime/this-firefox` → **Load Temporary Add-on** → `masker-extension/manifest.json`. For a permanent install you need Firefox Developer Edition or Nightly: set `xpinstall.signatures.required` to `false` in `about:config`, build the package and install it from `about:addons` → **Install Add-on From File**.

macOS / Linux:

```bash
cd masker-extension && zip -r -FS ../masker.xpi manifest.json masker.js popup.html popup.css popup.js icons $(ls config.local.json 2>/dev/null)
```

Windows 10 / 11 (Command Prompt or PowerShell, uses the built-in `tar`). Add `config.local.json` to the end of the list if you have one:

```bat
cd masker-extension && tar --format=zip -cf ..\masker.xpi manifest.json masker.js popup.html popup.css popup.js icons
```

## Organisation defaults

To pre-fill the custom list and internal domains for your company, copy `masker-extension/config.example.json` to `config.local.json` and edit it. That file is git-ignored. Everything can also be changed in the Settings tab.

## Notes

- Check the masked text before sending it. The "What was masked?" list shows what was caught.
- The tag-to-value table and the popup's text live in `storage.session`: memory only, cleared when the browser closes. Settings are kept in `storage.local`.
- `masker.js` has no DOM or browser dependencies and can be required from Node for testing.
