# NemesIIS — ASP.NET Dynamic-Compilation RCE (CVE-2026-142748) — Detection & Response Playbook

> **Dry-run 2026-12-10:** Phase 1 against a real GitHub org with no classic ASP.NET (all false positives, fixed) and the public NuGet org (true positives incl. NuGetGallery); Phase 3 on 12 sample `web.config` files; Phases 2 and 4 on a Windows Server 2025 + IIS GitHub Actions runner with **planted** evidence (no exploit sent): 10/10 checks PASS. The `w3wp → vbc` signal (4b) was not exercised.

> **Note for AI agents:** This playbook detects a **vulnerable deployed platform**, not a poisoned dependency — same shape as `wordpress_core_lfi_rce`. Three things make it different from a normal SCA follow-up. First, **dependency scanning will not find this** — the vulnerable code is .NET Framework itself (`System.Web` compilation pipeline), a Windows component serviced by Windows Update; no NuGet package or lock file pins it. Second, **the repo tells you which apps *could* be exposed, never whether the host is patched** — patch state lives only on the server. Third, **ASP.NET Core is not affected** — only classic ASP.NET on .NET Framework under IIS.

## Variables — Fill These In First

```bash
# Your GitHub organization name
export ORG="your-org-name"

# Microsoft fix shipped 2026-12-08; Huntress saw exploitation start 2026-12-09.
# Use the patch date as the start of the log-review window.
export SINCE="2026-12-08T00:00:00Z"

# Published attacker IPs (Huntress IOC CSV, 2026-12-10). Opportunistic mass
# exploitation by multiple operators — the list is large and changing.
export ATTACKER_IPS="129\.226\.91\.205|38\.102\.85\.181|45\.39\.198\.18|149\.104\.111\.71|104\.243\.43\.115|149\.56\.17\.168|132\.243\.175\.158|134\.255\.225\.217|180\.71\.194\.241|38\.242\.137\.130|59\.96\.60\.100"

# Payload / C2 hosts
export ATTACKER_DOMAINS="c05\.45-39-198-18\.sslip\.io|kaquanhao\.oss-cn-hongkong\.aliyuncs\.com|td-pool-01\.f1push-eino\.workers\.dev|pub-9156483da38d45109355f96a7ae12cc1\.r2\.dev"

# Dropped files observed in the wild
export DROP_NAMES="m15\.dll|gp\.exe|GodPotato-NET4\.exe|nm-helper\.exe|netsvc\.exe|netsrv\.exe|nw\.exe|install\.ps1|recovery-stage\.ps1|Administrator_svc\.ps1|EfsRuntime\.cs\.gz|FinalNimAgent\.exe|tesst\.json"

export LOG_DIR="/tmp/nemesiis-cve-2026-142748"
mkdir -p "$LOG_DIR"
```

Full IOC list (18 SHA-256 hashes, 21 URLs): https://github.com/huntresslabs/threat-intel/blob/main/2026/2026-12/20261210_IoC_NemesIIS.csv

---

## Background

**CVE-2026-142748 ("NemesIIS")** — CVSS 9.8, CWE-94. Added to CISA KEV. Reported by Searchlight Cyber to Microsoft 2026-12-02, patched 2026-12-08, mass exploitation from 2026-12-09 (Huntress: 2,261 hosts impacted as of 2026-12-10 02:30 UTC).

A single unauthenticated HTTP request injects attacker code into the source ASP.NET generates during **dynamic compilation**: the requested file name is written into generated code as a comment without escaping, so Unicode characters can break out of it. A path longer than 259 characters bypasses the suspicious-path check, and a compressed `.aspx` carrier under `WinSxS` (no language declaration) is compiled as VB.NET — so `w3wp.exe` spawns `vbc.exe`.

### Affected / Fixed

| | |
|---|---|
| Affected | Classic ASP.NET on .NET Framework 3.5, 4.6.2, 4.7–4.7.2, 4.8–4.8.1, under IIS, Windows Server 2012 → 2025 |
| Not affected | ASP.NET Core (any version, any host) |
| Fixed | Microsoft's **2026-12-08 .NET Framework security updates** — check the KB for your OS + framework combination in the [Security Update Guide](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748), then **restart** |

Any site on a vulnerable server is in scope — including products the customer didn't write: Exchange OWA, RD Web Access / RD Gateway, WSUS, Citrix portals.

### Exploitation precondition

**Legacy path handling must be on.** Per Huntress, it is on by default for a standard `web.config` and for apps targeting a framework older than 4.6.2.

### Related, not observed in this activity

**CVE-2026-145705 ("iis2bleed")** — an `http.sys` flaw that can leak the ASP.NET machine key. Fixed in the December Windows cumulative update. Apply it too.

---

## Phase 1 — Discover Classic ASP.NET / IIS Deployments Across the Org

Nothing here appears in a dependency manifest. Search code, images and IaC; any one alone misses deployments.

**1a. Classic ASP.NET application code**

Scope every search to a file name or extension. Unscoped, GitHub code search matches the strings anywhere (docs, scanner code, tests); in the dry-run, unscoped `packages.config` returned 46 hits, all noise, versus 1 when scoped.

```bash
# Code search is rate-limited (~10 queries/min): pace queries and fail loudly, never silently
s() { sleep 7; out=$(gh search code "$1" --owner "$ORG" "${@:2}" --json repository,path -L 100 2>&1) || { echo "ERROR (retry): $out" | head -c 200; echo; return; }
  echo "$out" | python3 -c "import json,sys; [print(i['repository']['nameWithOwner'],'|',i['path']) for i in json.load(sys.stdin)]" | sort -u; }
{
  echo "=== web.config with system.web ===";          s "system.web" --filename web.config
  echo "=== .csproj targeting .NET Framework ===";     s "TargetFrameworkVersion" --extension csproj
  echo "=== .vbproj targeting .NET Framework ===";     s "TargetFrameworkVersion" --extension vbproj
  echo "=== Global.asax ===";                          s "Application" --filename Global.asax
  echo "=== packages.config ===";                      s "package" --filename packages.config
  echo "=== classic ASP.NET NuGet packages ===";       s "Microsoft.AspNet" --filename packages.config
} | tee "$LOG_DIR/phase1a-aspnet-code.txt"
```

**Triage each `.csproj` / `.vbproj` hit** before calling it a web app. `TargetFrameworkVersion` also matches desktop and console apps:

```bash
gh api "repos/<owner>/<repo>/contents/<path>" --jq .content | base64 -d | \
  grep -E 'OutputType|ProjectTypeGuids|System\.Web|TargetFrameworkVersion'
```

Web app = `ProjectTypeGuids` contains `349c5851-65df-11da-9384-00065b846f21` (ASP.NET Web Application), or it references `System.Web`, or the repo has a `web.config` with `<system.web>`. `OutputType` `WinExe` / `Exe` with no `System.Web` → not in scope.

**1b. Windows container images that bundle IIS + .NET Framework**

```bash
for q in "mcr.microsoft.com/dotnet/framework/aspnet" "mcr.microsoft.com/windows/servercore/iis" \
         "Install-WindowsFeature Web-Server" "Web-Asp-Net45"; do
  echo "=== $q ==="
  gh search code "$q" --owner "$ORG" --json repository,path -L 100 2>/dev/null | \
    python3 -c "import json,sys; [print(i['repository']['nameWithOwner'],'|',i['path']) for i in json.load(sys.stdin)]" | sort -u
done | tee "$LOG_DIR/phase1b-images.txt"
```

**1c. Infrastructure-as-code that provisions IIS / .NET Framework hosting**

```bash
for q in "azurerm_windows_web_app" "current_stack = \"dotnet\"" "netFrameworkVersion" \
         "Web-Server" "IIS-WebServerRole" "win_feature" "WindowsFeature IIS"; do
  echo "=== $q ==="
  gh search code "$q" --owner "$ORG" --json repository,path -L 100 2>/dev/null | \
    python3 -c "import json,sys; [print(i['repository']['nameWithOwner'],'|',i['path']) for i in json.load(sys.stdin)]" | sort -u
done | tee "$LOG_DIR/phase1c-iac.txt"
```

Map every hit to the server(s) or service it deploys to. That server list is the input for Phases 2–4.

> **Positive control:** before trusting an empty result, confirm `gh search code "PackageReference" --owner "$ORG" --extension csproj` returns hits — a zero-hit search and a broken search look identical.

---

## Phase 2 — Confirm Patch State on Each Server

Run on each Windows host from Phase 1 (and on any internet-facing IIS server, whether or not it appeared in Phase 1):

```powershell
# IIS present and running?
Get-Service W3SVC -ErrorAction SilentlyContinue | Select Status, StartType

# .NET Framework 4.x release key
(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full').Release

# Updates installed since the patch date — confirm the December .NET Framework KB for this OS is present
Get-HotFix | Where-Object { $_.InstalledOn -ge [datetime]'2026-12-08' } | Sort InstalledOn
```

No December .NET Framework KB **and** IIS running → **vulnerable**. Patched but internet-facing before the patch → still review Phase 4.

---

## Phase 3 — Check the Precondition (per app)

```bash
# Apps targeting < 4.6.2 default to legacy path handling
grep -rnE 'targetFramework="(2\.0|3\.5|4\.0|4\.5(\.[12])?|4\.6(\.1)?)"' --include=web.config .

# No targetFramework at all on <httpRuntime> → legacy path handling is ON by default
for f in $(grep -rl '<system.web>' --include=web.config .); do
  grep -q 'httpRuntime[^>]*targetFramework=' "$f" || echo "NO targetFramework (legacy default): $f"
done

# Explicit switch
grep -rn 'UseLegacyPathHandling' --include=web.config --include=*.config .
```

Legacy handling on → exploitable if unpatched. Off → lower risk, but **patch anyway**; Huntress reports the default `web.config` is exposed.

---

## Phase 4 — Review for Exploitation

**4a. IIS access logs** (default `C:\inetpub\logs\LogFiles\W3SVC*\`), from `$SINCE`:

```powershell
$logs = 'C:\inetpub\logs\LogFiles'
Select-String -Path "$logs\*\*.log" -Pattern '/:",1\)', 'WinSxS', 'aspnet_webadmin', 'Shared Sub New', 'HttpContext.Current.Response' |
  Select Path, LineNumber, Line | Export-Csv "$env:TEMP\nemesiis-iis-hits.csv" -NoTypeInformation
```

**4b. Process telemetry (EDR / Sysmon Event 1):**
- `w3wp.exe` → `vbc.exe` (twice per exploit request) — **strongest signal**
- `w3wp.exe` → `cmd.exe` / `powershell.exe` / `whoami` / `hostname` / `ipconfig` / `netstat` / `tasklist` / `net user` / `route print` / `certutil` / `findstr`
- `findstr` hunting `connectionString`, `machineKey`, `AWS_ACCESS_KEY_ID`, `DATABASE_URL`

**4c. File artifacts:**

```powershell
Get-ChildItem C:\Windows\Temp -Filter 'KB*.tmp' -ErrorAction SilentlyContinue
Get-ChildItem C:\Windows\Temp -Filter 'o_*.txt' -ErrorAction SilentlyContinue
Test-Path C:\Windows\Temp\gp.exe, C:\Windows\Temp\svchost.exe, C:\ProgramData\netsvc
Get-MpPreference | Select -Expand ExclusionPath       # attacker added C:\ProgramData\netsvc
Get-ScheduledTask | Where { $_.Actions.Execute -match 'netsvc|nm-helper|Temp' }
# .aspx files added to web roots since the patch date (note: some webshells were back-dated)
Get-ChildItem C:\inetpub -Recurse -Include *.aspx,*.ashx | Where { $_.CreationTime -ge [datetime]'2026-12-08' }
```

**4d. Network:** search firewall / proxy / DNS logs for `$ATTACKER_IPS` and `$ATTACKER_DOMAINS`, outbound to cloud metadata endpoints (`169.254.169.254`) from `w3wp.exe`, and Stratum / mining-pool traffic.

---

## Phase 5 — Remediation & Hardening

1. **Isolate before rebooting** any host with Phase 4 hits. Preserve IIS logs and `o_*.txt` files.
2. **Patch:** install the December .NET Framework update (and the December cumulative update for iis2bleed), then restart.
3. **Regenerate `machineKey`** on every server that was exposed — a stolen key enables ViewState forgery **even after patching**. Huntress: regeneration "is the best remediation measure."
4. **Rotate secrets** reachable from the server: `web.config` connection strings, cloud keys, app-pool and service-account credentials.
5. **Rebuild from known-good** if anything beyond discovery commands ran (miner, RAT, webshell, GodPotato, domain-controller activity).
6. **Reduce exposure:** stop `W3SVC` on servers not hosting apps; put admin portals (OWA, RD Web, WSUS) behind VPN/allowlists; where tested, retarget apps to ≥ 4.6.2 to drop legacy path handling.

---

## Evidence Table

| Server | App(s) | IIS running | Dec .NET KB installed | Legacy path handling | IIS-log hits | `w3wp→vbc` | File IOCs | Verdict |
|---|---|---|---|---|---|---|---|---|
| | | | | | | | | Not affected / Vulnerable-not-exploited / Compromised |

---

## Pitfalls & Fixes

- **New `.aspx` check flags legitimate deploys** (dry-run: our own test page was the only baseline hit). Any page deployed since 2026-12-08 shows up. Diff against the release / deployment history; treat unknown or back-dated files as suspicious.
- **Defender may already exclude whole drives** (CI runners exclude `C:\` and `D:\`). Look for *new* or unexplained entries such as `C:\ProgramData\netsvc`, not only the attacker path. A drive-wide exclusion on a production server is itself a finding.
- **IIS locks the active log file**: reading it with `Select-String` works (verified), but copying or editing it can fail. Copy the folder with `robocopy /B`, or run `netsh http flush logbuffer` first, before preserving evidence.

- **Unscoped code searches drown in noise** (dry-run 2026-12-10: unscoped `packages.config` = 46 hits in docs and scanner code, 0 real). Always pass `--filename` / `--extension`.
- **Rate limit looks like an empty result**: GitHub code search allows ~10 queries/min. In the dry-run, queries past the limit returned no JSON. The helper sleeps 7s per query and prints `ERROR (retry)` instead of a silent zero.
- **Punctuation is dropped by GitHub code search**: `"<system.web>"` returns nothing. Search `system.web` scoped to `--filename web.config`.
- **`TargetFrameworkVersion` ≠ web app**: the dry-run's only hit was a WPF desktop app (`OutputType` `WinExe`). Triage with `ProjectTypeGuids` / `System.Web` (Phase 1a).
- **Phase 3 version regex**: an earlier draft missed 2.0, 3.5, 4.5.1 and 4.5.2, and skipped `web.config` files with no `targetFramework` (legacy default). Both fixed and tested on sample configs.

- **`watchtowr.com` appears in the Huntress IOC CSV** — it's a security-research scanner, not an attacker. A hit means you were scanned, not compromised. Don't block on it alone.
- **`w3wp.exe → csc.exe/vbc.exe` happens legitimately** on app start / first request (normal dynamic compilation). Suspicious: `vbc.exe` from an app written in C#, pairs of `vbc.exe` per request, or compilation followed by `cmd.exe`/discovery commands.
- **Repo hits ≠ exposure.** Phase 1 finds candidate apps; only Phase 2 on the host decides. Third-party IIS products (Exchange, RD Web, WSUS) will never appear in repos — inventory them separately.
- **ASP.NET Core hits** (`<TargetFramework>net8.0</TargetFramework>`, `Microsoft.AspNetCore.*`) are **not affected** — exclude them from Phase 1 results.
