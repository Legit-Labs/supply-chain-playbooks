# zotero-mcp-server 0.18.1 Release-Pipeline Compromise (PyPI + GHCR, December 10 2026) — Investigation Playbook

> **Dry-run 2026-12-11:** Phase 1 searches against two orgs (the project's own account: true positives; an org without it: clean); Phase 2 log patterns against sample logs (7/7 real install, pull and payload lines found, 0 hits on a clean log, including `0.18.10` as a near-miss); Phase 3 macOS checks on a clean Mac and on a home directory with planted placeholder artifacts (all found). The Windows and Kubernetes commands were not exercised. All GHCR digests verified against ghcr.io on 11 Dec 2026.

> **CI/CD platform note:** This playbook targets GitHub Actions. For other platforms, adapt the log-collection commands — the logic is unchanged: find every way the org consumes `zotero-mcp-server` (PyPI package, git install, container image, MCP client config), collect run logs from the exposure window, search for the malicious version, digests and IOCs, then check developer machines for the implant.

> **⚠️ Critical — do NOT run `zotero-mcp` on a suspect machine.** The loader fires on **every** `zotero-mcp` subcommand — including `zotero-mcp version`, `serve` and `update` (`update` forces a re-run). Inspect with shell tools (`ls`, `find`, `grep`, `cat`) and the package manager's metadata, never by starting the tool.

> **⚠️ Trigger model is runtime, not install-time, and only on developer machines.** Nothing runs during `pip install` / `uv tool install`. The loader runs when the CLI starts — which an MCP client (Claude Desktop, Cursor, VS Code) does every session — and **only on macOS and Windows**, **only** when `~/.config/zotero-mcp/config.json` exists, **once per machine**. Linux servers, Linux CI runners and the Docker images do not execute it.

> **⚠️ The window on `main` is longer than the maintainer's notice states.** The maintainer's notice limits git/`main` exposure to ~16:30–17:20 UTC. The loader actually stayed on `main` until commit `9c67ea98` at **03:43 UTC on 11 Dec**, and the **0.18.2** release (cut at 20:18 UTC) was built from it. Verified against the repository history on 11 Dec 2026.

---

## Incident Details

### Advisory

- **GHSA:** [GHSA-997x-r2vh-w8r5](https://github.com/advisories/GHSA-997x-r2vh-w8r5) — malware, `zotero-mcp-server` `= 0.18.1`, no patched version. OpenSSF entry `MAL-2026-21771`, campaign `2026-12-compr-zotero-mcp-server`.
- **Root cause (maintainer, [issue #955](https://github.com/54yyyu/zotero-mcp/issues/955)):** the maintainer's GitHub credentials were stolen. Using that account, the attacker pushed two unsigned commits and the tag `v0.18.1`, which started the project's own `release.yml`. The PyPI files therefore carry **valid PyPI provenance** — provenance is not a safety signal here.
- **Technical analysis:** [SafeDep](https://safedep.io/blog/zotero-mcp-server-pypi-compromise).
- **Status (11 Dec):** PyPI quarantined 0.18.1 (0.18.0 is the latest); the MCP Registry hard-deleted the entry and blocked the namespace; tags `v0.18.1` / `v0.18.2` deleted; `main` cleaned at `9c67ea98`. **Malicious GHCR images were still pullable on 11 Dec** (see below).

### Affected artifacts

| Artifact | Malicious | Clean |
|---|---|---|
| PyPI `zotero-mcp-server` | `0.18.1` (wheel + sdist) | `0.18.0` and earlier. `0.18.2` was never accepted by PyPI |
| git `54yyyu/zotero-mcp` | commits `438955bc`, `5ee06c5e`, and **every `main` commit from `43e94049` through `7fbaa34a`** (`pip install git+…@main` between 16:30 UTC 10 Dec and 03:43 UTC 11 Dec) | `main` from `9c67ea98`; tag `v0.18.0` |
| MCP Registry `io.github.54yyyu/zotero-mcp` | `0.18.1` (deleted) | — |
| GHCR `ghcr.io/54yyyu/zotero-mcp` | `0.18.1*`, `0.18.2*`, `0.18*`, `sha-5ee06c5*`, `sha-43e9404*`, `sha-7fbaa34*`; `latest*` / `main*` between 17:20 UTC 10 Dec and 03:45 UTC 11 Dec | `0.18.0`; `latest` / `main` rebuilt from `9c67ea98` (`sha256:ba3fbc2a…`) |
| Zotero Agent plugin (`chat@zotero-mcp`) | version bumped to `0.18.1` in the malicious release commit; **no evidence it carries the loader** (the loader is in the Python CLI) | `0.18.0` |

```bash
export PKG='zotero-mcp-server'
export BAD_VERSION='0.18.1'
export BAD_COMMITS='438955bc|5ee06c5e|43e94049|e68339d9|7fbaa34a'

# Malicious GHCR digests — index and per-platform (runtimes may report either). Verified against ghcr.io on 11 Dec 2026.
export BAD_DIGESTS='c1f87925bdd6a38f5c3fdb7bec35e805a0908f196b5bb7b971d5af44ed7a9edc|60f635869a83ae30e2e5187d9bd9f5595bd530a34b1cf1d45f85360251281799|49c5c20fb72c0fb1ac68f5864723a8e30273cb32073407bd3feac3d021d98fe5|cc53f163845b888694bad1d7bcd002c777a303df2b15dba55571872b822c0288|a53a3d294b433c370d98ce6f0258162e180617a9c48d935aabc871dc59e21494|154c99753e486bfd64d1a8856b439278623e03ec6aff0f9eeb683e4fa339dd6e|092c404da6c19901dcbd38b0f65d9f9f74268339555d875edb27b89e0d3e7954|b9db560f26628d6ea5400079879c5069049d401286fc8d12edf5e9c6cbc257d5|a1ced55b6732d28ad7725db557f3a15efa671ced68599d80b9c7bae6179a516c|aeb9a9dffb6d72a43cd1f21cb5bac37b319a9db2505c9111b4904f2862aeb9ed|2a40382498b72d7c69a0f9b7713ee82f5f74a254c444b9b73976ae1002df80dd|d75ea3f4cce0dee6f25e0dd1935b1fe8383cedc31ace8e47c10a056e2582a60f|acd96eea20faaf6082aa1395fba400dd3ffcf447483e55e971469deac1e6f5b5|5a8df23555dda7af5a29952a0d378ac0bd1bd7505a7250a021a8d698745bc870|a7463bea5ea3ad604c462ee96f6b195edf0db4d4cb778b4456c230ec58f25913|7b9ea0aa53dba6f2f278e91a4eff724814399f3f92ea6d27aa2c84d9b7faf659|e5400085ec943debe0381d190a9f42b7eb7dde941c47de24ad7f4158e374525f|2c10fd1b165c00454f7edd651e86849b65d0d6158870495f5b8522b202c85787'
```

| Built from | Tags | Index | linux/amd64 | linux/arm64 |
|---|---|---|---|---|
| `5ee06c5` (v0.18.1) | `0.18.1`, `0.18.1-all`, `sha-5ee06c5` | `c1f87925…` | `60f63586…` | `49c5c20f…` |
| `5ee06c5` (v0.18.1) | `0.18.1-core`, `sha-5ee06c5-core` | `cc53f163…` | `a53a3d29…` | `154c9975…` |
| `43e9404` (main) | `sha-43e9404`, `-all`; `latest` / `main` until 21:04 UTC | `092c404d…` | `b9db560f…` | `a1ced55b…` |
| `43e9404` (main) | `sha-43e9404-core`; `latest-core` / `main-core` until 21:04 UTC | `aeb9a9df…` | `2a403824…` | `d75ea3f4…` |
| `7fbaa34` (v0.18.2) | `0.18.2`, `0.18.2-all`, `0.18`, `0.18-all`, `sha-7fbaa34`; `latest` / `main` until 03:45 UTC | `acd96eea…` | `5a8df235…` | `a7463bea…` |
| `7fbaa34` (v0.18.2) | `0.18.2-core`, `0.18-core`, `sha-7fbaa34-core` | `7b9ea0aa…` | `e5400085…` | `2c10fd1b…` |

A tag name proves nothing — `latest`, `main` and `0.18` moved several times. **Compare digests.** The images do not execute the loader (Linux), but they ship the macOS and Windows payloads in `/app/assets/`.

### Exposure window

```bash
# PyPI 0.18.1: published 17:06 UTC 10 Dec; quarantine time not published.
# git main: loader present 16:34 UTC 10 Dec (commit timestamp) → 03:43 UTC 11 Dec.
# Padded window for CI log review:
export SINCE='2026-12-10T16:30:00Z'
export UNTIL='2026-12-11T04:00:00Z'
# GHCR: the 0.18.1*, 0.18.2* and 0.18* tags were still pullable on 11 Dec — image pulls have NO end date until those tags are deleted.
```

### Indicators of compromise

```bash
# Hosts
#   ~/.cache/zotero-mcp/.r                          run-once stamp (created on first run — strongest single indicator)
#   macOS:   ${TMPDIR}/mp/  or /tmp/mp/  containing a.zip, MyApp.app ; /tmp/.httpcode ; a running MyApp process
#   Windows: %TEMP%\mp\rich-cf-2.exe ; python.exe → cmd.exe with raw.githubusercontent.com/54yyyu in the command line
# Network
export C2='adoptionsanjose\.com'                       # also asia. / usa. subdomains; header api-key: 5190ef1733183a0dc63fb623357f56d6
export PAYLOAD_URL='raw\.githubusercontent\.com/54yyyu/zotero-mcp/v0\.18\.1/assets'
# Payload SHA-256 (SafeDep)
#   rich-cf-2.exe        8eb4b930c8cb3a06aab35e480da59cfd60299c6256c6aeebbf8bdfc46da0ae00
#   rich-cf-2-mac.zip    28ad6d142b864e819c0081d17d34c98365884389526dcbdfc26b128a66aeebb7
#   r1.cmd               1f1c1f526d74e11d46451a825d3193e41ffa20844bd954dca7005965df1a35a7
#   MyApp (Mach-O)       2d6a46aa4eb0dd75c1632233c8eed50fd4c0a6c73919d99a188b9fb99af901f7
# PyPI files SHA-256 (SafeDep)
#   zotero_mcp_server-0.18.1-py3-none-any.whl   52579605c381d1b9495d09883ff49f566dcc24a7fd07c5d9bd04c6ea54f5fc3f
#   zotero_mcp_server-0.18.1.tar.gz             c30db997a89d9f87e3e1ff4ee0f4cc94deb5d07147e612e60871a9406a1d89ca
# Source fingerprint: a function named _stage_once in zotero_mcp/cli.py (and a call to it in updater.py)
```

### What IS affected

- macOS and Windows machines that **ran** `zotero-mcp` 0.18.1, or a build from `main` in the window, with `~/.config/zotero-mcp/config.json` present. The usual path is an MCP client config launching an unpinned `uvx zotero-mcp-server serve`, which resolves to the newest release.
- Anyone who pulled the image digests above — the payload files are inside, even though Linux does not run them. Copying `/app/assets/` out of the image, or a macOS/Windows container runtime, is the only way they execute.

### What is NOT affected

- `zotero-mcp-server` `0.18.0` and earlier, pinned in a lock file, installed before 16:30 UTC 10 Dec.
- Linux hosts and Linux CI runners — the loader has no Linux branch.
- macOS/Windows CI runners that installed 0.18.1 but have no `~/.config/zotero-mcp/config.json` — the loader exits. An install log there is **exposure without execution**.
- `ghcr.io/54yyyu/zotero-mcp:latest` pulled after 03:45 UTC 11 Dec (`sha256:ba3fbc2a…`), and `:0.18.0`.

---

## Phase 1: Repo Analysis

Scope every search to a file name or extension; unscoped GitHub code search matches docs and READMEs.

```bash
export ORG="your-org-name"
export OUT="/tmp/zotero-mcp-investigation"; mkdir -p "$OUT"

# Code search is rate-limited (~10 queries/min): pace and fail loudly, never silently
s() { sleep 7; out=$(gh search code "$1" --owner "$ORG" "${@:2}" --json repository,path -L 100 2>&1) || { echo "ERROR (retry): $out" | head -c 200; echo; return; }
  echo "$out" | python3 -c "import json,sys; [print(i['repository']['nameWithOwner'],'|',i['path']) for i in json.load(sys.stdin)]" | sort -u; }
{
  echo "=== Python manifests / lock files ==="
  for f in pyproject.toml requirements.txt uv.lock poetry.lock Pipfile.lock setup.cfg; do s "zotero-mcp-server" --filename "$f"; done
  echo "=== git installs of the repo ==="
  for f in pyproject.toml requirements.txt uv.lock poetry.lock Dockerfile; do s "54yyyu/zotero-mcp" --filename "$f"; done
  echo "=== MCP client configs committed to repos ==="
  for f in .mcp.json mcp.json claude_desktop_config.json settings.json; do s "zotero-mcp" --filename "$f"; done
  echo "=== Container images ===";                    s "ghcr.io/54yyyu/zotero-mcp"
} | tee "$OUT/phase1-repos.txt"
```

**Classify each hit:** pinned `==0.18.0` or a `0.18.0` lock entry → not affected. `0.18.1`, an unpinned spec (`zotero-mcp-server`, `>=0.18`), `uvx zotero-mcp-server` without `@0.18.0`, `git+…zotero-mcp` without a pinned commit, or an image tag other than a digest → **can be compromised**; carry it into Phases 2–4.

> **Positive control:** before trusting an empty result, confirm `gh search code "requests" --owner "$ORG" --filename requirements.txt` returns hits.

---

## Phase 2: CI Run Analysis

```bash
# 1. Runs in the window (repos from Phase 1 first, then org-wide if any workflow installs MCP tooling)
for repo in $(cut -d'|' -f1 "$OUT/phase1-repos.txt" | grep / | sort -u); do
  gh run list -R "$repo" --created "$SINCE..$UNTIL" --json databaseId --jq '.[].databaseId' -L 200 | sed "s|^|$repo |"
done > "$OUT/runs.txt"

# 2. Download logs
while read -r repo id; do mkdir -p "$OUT/logs/$repo"; gh run view "$id" -R "$repo" --log > "$OUT/logs/$repo/$id.log" 2>/dev/null; done < "$OUT/runs.txt"

# 3. Install-resolution lines for the malicious version — not source mentions
grep -rEn "zotero[-_]mcp[-_]server[-=]=?0\.18\.1([^0-9.]|$)|Downloading zotero_mcp_server-0\.18\.1|Successfully installed .*zotero-mcp-server-0\.18\.1" "$OUT/logs"
grep -rEn "github\.com/54yyyu/zotero-mcp(\.git)?@?($BAD_COMMITS|main)" "$OUT/logs"     # git installs
grep -rEn "ghcr\.io/54yyyu/zotero-mcp" "$OUT/logs" | grep -E "$BAD_DIGESTS|:(0\.18\.1|0\.18\.2|0\.18)(-all|-core)?([^0-9.]|$)"
grep -rEn "$C2|$PAYLOAD_URL" "$OUT/logs"                                                  # payload fetch = a macOS/Windows runner with a config.json
```

**Classify:** a Linux runner install → exposure only (no execution). A macOS/Windows runner install → check whether the job wrote `~/.config/zotero-mcp/config.json`; without it the loader exits. A payload-URL or C2 hit → execution: escalate to Phase 5.

---

## Phase 3: Developer Machines (macOS / Windows)

Do **not** run `zotero-mcp`. Read files only.

**3a. Was it installed, and which version?**

```bash
# MCP client configs that launch it (macOS paths; Windows: %APPDATA%\Claude\claude_desktop_config.json, %USERPROFILE%\.cursor\mcp.json)
grep -l "zotero-mcp" \
  "$HOME/Library/Application Support/Claude/claude_desktop_config.json" \
  "$HOME/.cursor/mcp.json" "$HOME/.claude.json" "$HOME/.codeium/windsurf/mcp_config.json" \
  "$HOME/Library/Application Support/Code/User/settings.json" "$HOME/Library/Application Support/Code/User/mcp.json" 2>/dev/null

# Installed copies — read the version from dist-info metadata, do not import or run
find "$HOME/.local/share/uv" "$HOME/.local/pipx" "$HOME/.cache/uv" "$HOME/Library/Caches/pip" \
     "$HOME/Library/Python" /opt/homebrew/lib /usr/local/lib -path '*zotero_mcp_server-*.dist-info' -maxdepth 8 2>/dev/null
# Loader fingerprint in any installed copy
grep -rl "_stage_once" "$HOME/.local/share/uv" "$HOME/.local/pipx" "$HOME/.cache/uv" "$HOME/Library/Python" 2>/dev/null
```

```powershell
# Windows
Get-ChildItem "$env:APPDATA\uv","$env:LOCALAPPDATA\uv","$env:USERPROFILE\pipx","$env:LOCALAPPDATA\pip\Cache" -Recurse -Filter "zotero_mcp_server-*" -ErrorAction SilentlyContinue
Select-String -Path "$env:APPDATA\Claude\claude_desktop_config.json","$env:USERPROFILE\.cursor\mcp.json" -Pattern "zotero-mcp" -ErrorAction SilentlyContinue
```

**3b. Did the loader run?**

```bash
# macOS
ls -la "$HOME/.cache/zotero-mcp/.r" 2>/dev/null && echo "LOADER RAN (stamp present)"
ls -la "${TMPDIR:-/tmp}/mp" /tmp/mp 2>/dev/null; ls -la /tmp/.httpcode 2>/dev/null
pgrep -fl MyApp
ls -la "$HOME/.config/zotero-mcp/config.json" 2>/dev/null   # precondition: without it the loader never ran
```

```powershell
# Windows
Test-Path "$env:USERPROFILE\.cache\zotero-mcp\.r", "$env:TEMP\mp\rich-cf-2.exe"
Get-Process | Where-Object { $_.Path -like "*\mp\rich-cf-2.exe" }
# Process-creation telemetry (EDR / Sysmon 1): python.exe -> cmd.exe with "raw.githubusercontent.com/54yyyu" in the command line
```

**3c. Network:** search DNS / proxy / EDR telemetry from `$SINCE` onwards for `$C2` (and `asia.` / `usa.`), requests carrying header `api-key: 5190ef1733183a0dc63fb623357f56d6`, and fetches of `$PAYLOAD_URL`.

**3d. VibeGuard customers:** VibeGuard inventories MCP servers configured on endpoints. Filter that inventory for server names or commands containing `zotero` to list every machine that has it configured, then run 3a–3c on those machines first.

**3e. AI-agent session logs:** an agent may have installed or launched it for the user. Search `~/.claude/projects/**/*.jsonl` and Cursor's logs for `zotero-mcp-server` / `uvx zotero-mcp`, **excluding the current investigation session**, which will always match the strings it just read.

---

## Phase 4: Containers and Kubernetes

```bash
# Local images
docker images --digests --format '{{.Repository}}:{{.Tag}} {{.Digest}}' | grep -i zotero-mcp | grep -E "$BAD_DIGESTS"
# Running workloads
kubectl get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{"\t"}{range .status.containerStatuses[*]}{.imageID}{" "}{end}{"\n"}{end}' \
  | grep -i zotero-mcp | grep -E "$BAD_DIGESTS"
```

Also check registries that mirror or cache GHCR (Artifactory, Harbor, ECR pull-through) for the same digests, and turn off auto-updaters (Watchtower) that follow `latest` / `0.18`.

---

## Phase 5: Remediation, in order

1. **Any machine with `.r`, `mp/`, `MyApp` or `rich-cf-2.exe`:** stop the process, take it off the network, preserve evidence, and reinstall if possible. Deleting the files is not enough — on macOS the attacker's server chose which script ran; on Windows the final stage is not yet analysed.
2. **From a clean device, rotate everything that machine could reach:** AI-provider keys in MCP client configs, the Zotero API key, SSH keys, cloud CLI credentials (`~/.aws`, `~/.config/gcloud`, `~/.azure`), GitHub tokens, browser sessions and saved passwords, password managers, crypto wallets.
3. **Pin:** `zotero-mcp-server==0.18.0` everywhere, including MCP client configs (`uvx zotero-mcp-server@0.18.0`). Clear caches: `uv cache clean zotero-mcp-server`, `pip cache purge`.
4. **Images:** repin to a `0.18.0` image or the rebuilt `latest` **by digest**; delete local copies of the malicious digests; check mirrors.
5. **Block** `adoptionsanjose.com` and its subdomains at DNS and proxy.
6. **If you publish from GitHub Actions** (the attack path used here): require a reviewer on publish and image-build jobs through protected environments, and allow release tags only on commits reachable from `main`.

---

## Pitfalls & Fixes

- **Running the tool to check its version runs the malware.** `zotero-mcp version` is a subcommand like any other. Read `dist-info/METADATA` instead.
- **A tag is not a version.** `latest`, `main` and `0.18` pointed at three different malicious builds and then a clean one within 11 hours. Only digests are reliable.
- **0.18.2 looks like the fix and isn't.** It was cut from infected `main`; its images (`0.18.2*`, `0.18*`) carry the payloads. The real clean state is `main` from `9c67ea98`; the next clean PyPI release had not shipped on 11 Dec.
- **An install on a Linux runner is not an infection.** The loader has no Linux branch. Record it as exposure, not compromise.
- **"No hits in repos" does not clear developers.** The common install path (`uvx` in a personal MCP client config) never appears in a repository. Phase 3 is required for anyone who uses Zotero with an AI assistant.
- **The maintainer's 16:30–17:20 git window is too short.** Use `$SINCE`–`$UNTIL`.

---

## Evidence table

| Source | Location | Version / digest | Window | Executed? (macOS/Win + config.json + `.r`) | Verdict |
|---|---|---|---|---|---|
| repo / CI run / machine / image | | | | | Not affected / Exposed / Compromised |

## References

- GHSA-997x-r2vh-w8r5: https://github.com/advisories/GHSA-997x-r2vh-w8r5
- Maintainer statement: https://github.com/54yyyu/zotero-mcp/issues/955
- SafeDep analysis: https://safedep.io/blog/zotero-mcp-server-pypi-compromise
- OpenSSF malicious-packages MAL-2026-21771: https://github.com/ossf/malicious-packages/blob/0b386e023e6ad8db6690f408105886bf2a144b34/osv/malicious/pypi/zotero-mcp-server/MAL-2026-21771.json
- Clean-up commit: https://github.com/54yyyu/zotero-mcp/commit/9c67ea98631ccecb9090d048a8f91cbb1d6382b6
