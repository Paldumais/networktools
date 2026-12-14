# NetworkTools

Windows network troubleshooting from a single PowerShell script. Check adapter settings, compare DNS and ping results, or save a readable report for a support ticket.

## Start here

Use Windows PowerShell 5.1 or PowerShell 7 on Windows 10 or 11 with the built-in networking modules. Start in a regular terminal. Only reset requires an administrator.

```powershell
git clone https://github.com/Paldumais/networktools.git
cd networktools
.\NetworkTool.ps1 -Mode Diagnostic -Report
```

Run `.\NetworkTool.ps1` for the menu. Direct modes return to the terminal without waiting for a keypress.

| Mode | What it checks or changes |
| --- | --- |
| `Diagnostic` | Local OS, uptime, service status, firewall profiles and adapter counters |
| `Info` | IP addresses, gateways, configured DNS servers, external pings and DNS lookups |
| `SpeedTest` | HTTPS download samples and four pings per target |
| `Full` | All three checks above. Never runs a repair |
| `Reset` | Disruptive system-wide repair. Read the warning below first |

### When a website won't load

1. Run `.\NetworkTool.ps1 -Mode Info`. Check the active adapter for an address, gateway and DNS servers.
2. If IP pings work but name lookups fail, check your resolver and any captive portal. A failed ping alone can mean ICMP is filtered.
3. Run `.\NetworkTool.ps1 -Mode Full -Report` for a broader snapshot. Compare adapter error counters across two runs to see whether they are increasing.

### Logs and reports

By default, logs go to `$env:USERPROFILE\Documents\NetworkTool`. Use a dedicated folder with `-LogPath`. The tool rotates logs and prunes older matching log files. HTML snapshots stay until you delete them.

```powershell
.\NetworkTool.ps1 -Mode Full -Silent -Report -LogPath "$env:LOCALAPPDATA\NetworkTools"
```

Open the resulting HTML locally or print it to PDF. Menu option 7 updates the current session's snapshot. **Review before sharing.** The files can identify the computer, user, MAC addresses, network addresses and DNS servers.

`-Silent` requires a non-menu mode. Exit code 0 means the run completed, even if individual probes failed. Review the log for findings. A rejected request, fatal error or failed reset returns 1.

### Traffic and configuration

Info resolves google.com, microsoft.com and github.com. Info and SpeedTest ping Google, Cloudflare, OpenDNS and Quad9 by default. SpeedTest requests about 11 MB from Cloudflare. Each sample includes connection setup, so use it as a quick estimate. For a local check without these external probes, choose Diagnostic.

Pass a JSON file with `-ConfigFile .\settings.json`. For example, to skip downloads and measure latency only in SpeedTest, save this file.

```json
{
  "TimeoutSeconds": 15,
  "RetryAttempts": 2,
  "PingTargets": ["1.1.1.1", "9.9.9.9"],
  "SpeedTestUrls": []
}
```

Custom downloads must use direct HTTPS URLs with a binary response up to 32 MiB. Redirects are disabled. Other keys are `RequiredServices` (names for inspection), `MaxLogFiles` (1–1000) and `MaxLogSize` (1024–1073741824 bytes). Download timeouts accept 1–300 seconds and adapter retrieval allows 1–10 attempts.

## Reset with care

> **This can drop remote sessions and change static IP or proxy settings.** Record your settings first. Use a local administrator terminal with a way to restore connectivity.

```powershell
.\NetworkTool.ps1 -Mode Reset -NoRestart
```

Review the prompt and type `yes` to proceed. The tool flushes DNS, releases and renews DHCP leases, clears ARP and NetBIOS caches, resets Winsock, IP stacks and the WinHTTP proxy. A reboot may be needed. `-NoRestart` suppresses the reboot prompt.

**Automation change** — Unattended reset requires both `-Silent` and `-Force`. The latter skips confirmation. Service checks no longer trigger forced service restarts.

## Development

Run `.\tests\Smoke.ps1` on Windows. It checks parsing, option guards, config validation, loss calculations, report escaping and an offline run without executing repairs. Report problems in [Issues](https://github.com/Paldumais/networktools/issues) with your Windows and PowerShell versions and a redacted log excerpt.

MIT license.
