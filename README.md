# Supply Chain Compromise Playbooks

Agent-ready playbooks for detecting and remediating supply chain compromises.
Each playbook is designed to be executed by an AI coding agent. The playbooks
target GitHub Actions by default but can be adapted to any CI/CD platform —
the investigation logic is the same.

## Usage

Give your AI coding agent this prompt:

```
Check the repo at https://github.com/Legit-Labs/supply-chain-playbooks for
available playbooks and ask me which one I want to run.
```

The agent will list the available compromises, ask which one to investigate,
then execute the playbook against your org.

Playbooks write structured evidence to `/tmp/supply-chain-scan-<component>/` —
CSV files that can be reused for follow-up analysis without re-downloading logs.

Each playbook produces:
- **Repo analysis table** (`evidence-repos.csv`) — dependency posture per repo
- **CI runs table** (`evidence-ci-runs.csv`) — what happened during the exposure window
- **Executive summary** — verdict and key findings

---

## Compromises

### Apache ActiveMQ Classic pre-auth RCE via WebSocket subprotocol — CVE-2026-149118 (December 26, 2026)

Anyone who can reach an ActiveMQ Classic **WebSocket connector** (`ws://` or `wss://`,
port 61614 by default) can make the broker load a configuration file from their own
server and run code, **without logging in** (Apache: critical). Affected: **5.14.0–5.19.12**
and **6.0.0–6.4.0**, in the broker distribution, the `apache/activemq` and
`apache/activemq-classic` images, and apps that embed `activemq-http`, `activemq-all` or
`activemq-osgi` (the jars with the WebSocket code; `activemq-broker` alone is not affected). The configuration shipped up to 5.19.6 / 6.2.5 turns
the WebSocket connector on; later releases ship it off, but upgraded brokers keep their
old configuration. **5.19.13** and **6.4.1** fix it; `apache/activemq-classic` has no fixed
tag. No attacks in the wild reported, no IOCs published.

- [Playbook](activemq_ws_subprotocol_rce/playbook.md): org-wide discovery (code search
  for broker packages, images and `ws://` connectors in configs and code, running pods
  and hosts); a read-only `amq-check.sh` (sh/busybox) that finds every running or
  installed broker and embedded copy, reads its version, the configuration it was
  started with and its active WebSocket connectors and listening ports; an image check
  for images without a shell; a safe probe that tells fixed (`400`) from affected
  (`101`/`500`) WebSocket ports; log patterns, disk and process checks for a second
  broker started inside the broker; and remediation. Dry-run: the attack against
  official images 6.2.5, 5.19.6, 6.4.0 with WebSocket turned on and
  `apache/activemq-classic:6.2.0` (each fetched the attacker's file before login) and
  against 6.4.1 and 5.19.13 (rejected with `400`); the check script on those, on a broker
  started with a custom config path or a `broker:(...)` URI, a stopped install, an
  app-embedded broker, fat-jar, WAR, EAR and Quarkus copies, broker-only jars, a jar on a
  separate mount, two broker versions in one install, a missing config, namespaced,
  multi-line, single-quoted, commented and `${...}` connectors, 6.10.x and 5.12 installs;
  the image check on four official images, a fixture image and a missing image; the probe
  on every case; the log search on attacked and clean brokers and the web console's own
  `vm://localhost` line; the Docker loop on a container without a shell.

### Adminer pre-auth RCE via PDO PostgreSQL — GHSA-ppcf-545x-q33p (December 25, 2026)

Anyone who can open the login page of **Adminer 6.3.3 or older** can run code on the
web server **without logging in** (Critical, CVSS 9.8, no CVE). Adminer connects to
the server the visitor names before it checks the login, and its PDO PostgreSQL driver
lets a NUL byte in the database name turn the user name or password into libpq options;
`sslkey` then makes OpenSSL load a file uploaded in the same request. Needs `pdo_pgsql`,
a temp directory without `noexec`, OpenSSL 3.x and any SSL-enabled PostgreSQL server
Adminer can reach (your own works; no attacker server needed): the official `adminer`
Docker image meets them all. **6.3.4** fixes it; the image's `5`
tags have no fix. No attacks in the wild reported, no IOCs published.

- [Playbook](adminer_pdo_pgsql_rce/playbook.md): org-wide discovery (code search,
  `composer.lock`, clone-and-grep for committed `adminer.php`, running pods); a read-only
  `adminer-check.php` that finds every Adminer copy, reads its version, checks for the
  PostgreSQL driver and `pdo_pgsql`, and in the official image compares `adminer.php`
  and every plugin file with what the image ships, plus `.user.ini` / `.htaccess` files
  that prepend code; release-hash, Composer-tree and `dpkg -V` tamper checks; login-page reachability; a log search that decodes every
  `%00` request (encoded parameter names included) and records how far back the logs
  go; recent files and running processes in each container; and remediation. Dry-run: the advisory's proof of concept against `adminer:6.3.2`
  (code ran) and `6.3.4` (blocked); the check script on official images 4.8.1, 5.5.1,
  6.3.2, 6.3.4 and 6.3.2-fastcgi, a renamed full build, the MySQL-only build, the Debian
  trixie package, a Composer vendor tree, PHP 7.0 syntax, five `.ini` spellings, a
  changed `adminer.php`, a planted plugin, an edited plugin and a deep planted file; the
  release-hash loop on 4.8.1 – 6.3.4 with a simulated failed download; php-fpm vs nginx
  logging; the log decoder on a real attack, an encoded attack, a probe and normal
  logins; the attack with every option in the password, against an ordinary
  SSL-enabled PostgreSQL 17, and against Adminer's own `127.0.0.1:8080`
  (`sslnegotiation=direct`); a payload that left a running process, a zombie process,
  files in `/tmp` and a `.user.ini`; and twelve evidence-review cases judged by fresh agents

---

### AdalFlow PyPI compromise — adalflow 1.1.5–1.1.13 steal credentials on import (December 24, 2026)

An attacker uploaded nine malicious versions of **adalflow** (1.1.5–1.1.13) straight to
PyPI between 21:48 and 23:36 UTC. PyPI quarantined `adalflow`, `adalflow-runtime` and
`adalflow-common` at about 00:00 UTC, but the files still download by direct link (a `uv.lock`
pin still installs them) and Tencent's public mirror still serves them. `import adalflow` downloads and
runs a stealer (AI-provider, cloud, Git, registry and CI secrets; GCP/Azure metadata tokens;
browser data and wallets on laptops), which fell back to the PyPI description of the
attacker-owned `adalflow-runtime` / `adalflow-common`. It leaves `zzzz_adlrt.pth` in
`site-packages`, a `# adalflow` crontab line and, as root on Linux, a `dbus-session-helper`
service, cron job and PAM hook. `acme-internal` 1.0.0 carries a loader too. 1.1.4 is the last
clean release.

- [Playbook](adalflow_supply_chain/playbook.md): org-wide discovery (paced code search on
  dependency and build files that records failed or incomplete searches, plus direct reads of
  large lock files that code search does not index); a CI-log scan of every run attempt for
  pip, uv and poetry install, update and failed-install lines, quiet installs and IOCs; a
  shell-only host check that starts with a no-sudo PAM check (package files labelled live or
  copy, the `.pth` hook in `site-packages` or `dist-packages`, payload cache, crontabs, root
  persistence, a Python process posing as `systemd-timesyn`, archives by SHA-256); an image
  check that lists files and reads crontabs without starting the container; pip caches,
  internal and public mirrors and CI dependency caches; blast radius; and the order for removing
  the persistence.
  Dry-run: harmless stand-in wheels for 1.1.4, 1.1.7 (`_bootstrap.py`), 1.1.11 (`_compat.py`),
  `adalflow-runtime` and `acme-internal` served from a local index with PyPI's cache headers;
  root and non-root infected hosts, Poetry and uv virtualenvs under `~/.cache`, system
  `dist-packages`, a clean host with decoys (`otherlib/_compat.py`, `distutils-precedence.pth`,
  the real `systemd-timesyncd`, a private `acme-internal`, a harmless `/tmp/.c`), pip and uv
  caches, three images and a missing one, real pip and uv output for the quarantined project (and `uv sync --frozen` still installing it
  from a lock),
  re-run attempts, the repo scan in bash and zsh, code search against a real org, a wrong org
  name and a bad token, and eleven evidence-review cases judged by fresh agents.

---

### PHP December 2026 security release — 15 CVEs, 5 critical, PHP 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1 (December 17, 2026)

The PHP project fixed the same 15 security advisories on every supported branch. The five
critical ones are a shell escaping bypass with legacy multibyte charsets that leads to
command injection through `escapeshellcmd()`, `mail()`'s fifth argument or, with a GB18030
shell, `escapeshellarg()` (CVE-2026-128988),
a mysqlnd escaping bypass on `gb18030` connections that leads to SQL injection
(CVE-2026-151070), two memory corruption flaws in the Apache module, `mod_php`, reached
through a PHP-backed `ErrorDocument` or `virtual()` / SSI includes (CVE-2026-151113,
CVE-2026-150630), and OPcache JIT memory corruption (CVE-2026-150691). Each needs a
specific, mostly non-default setup. PHP 8.1 and older get no fix, and 8.2 reaches end of
life on 2026-12-31. No exploitation in the
wild at disclosure. The PHP runtime lives in **container images and hosts**, not in
`composer.lock`, so manifest scanning won't see it.

- [Playbook](php_2026_12_security_release/playbook.md): org-wide discovery of PHP
  Dockerfiles, manifests, apps and code that calls the vulnerable functions; version
  resolution from the image config or the running container, with a classifier for all
  five branches and distro builds; a per-container exposure check that decides which
  critical flaw is reachable (SAPI, PHP-backed `ErrorDocument`, `virtual()`, effective
  JIT state for the web server, ZTS, installed legacy locales, musl and `/bin/sh`,
  `escapeshellcmd()` / `escapeshellarg()` / `mail()` /
  `gb18030` / `getTransitions()` in code, config and env); a harmless in-place test of
  both escaping bypasses with the deployment's own PHP; behavioral review (worker
  crashes, worker child processes, SQL injection traces); and remediation. Dry-run: a
  Kubernetes lab with `mod_php` 8.3.37, PHP-FPM 8.4.28 and 8.4.29 and MySQL 8.4 — every
  planted condition found, and the in-place test returned vulnerable on 8.4.28 and
  correct on 8.4.29; also checked on Debian 13 `php8.4-fpm`, Alpine, PHP 7.3 and 5.6

---

### Redis CI compromise — packages.redis.io signing key compromised and revoked (December 13–16, 2026, ongoing)

An attacker used compromised GitHub tokens of two Redis engineers to push secret-dumping
workflows to public and internal Redis repositories on December 14. Two payloads reached
the `memtier_benchmark` `Build` environment, which held the key that signed the
packages.redis.io APT repository. Redis now says that key "has been compromised and is
revoked"; on December 16 it moved to separate new APT and RPM keys and re-signed every
package. Redis also confirmed 8.4 MB of backups taken from 26 entry-level Redis Cloud
databases. No tampered package or container image has been found so far, and Redis's
verification of Terraform provider 2.21.0 (released during the attack) is pending.

- [Playbook](redis_ci_signing_key/playbook.md): find Dockerfiles, CI jobs and scripts that
  still fetch the old key (`packages.redis.io/gpg`, the old key ID or fingerprint) or
  disable signature checks, find images that contain the old key, classify CI runs in
  the 13–16 December window, check Terraform provider 2.21.0 usage and Redis Cloud
  notices, then replace the key with a pinned fingerprint check and rebuild. Dry-run:
  discovery against a public org with true positives, and the image check against
  local test images

---

### zotero-mcp-server — hijacked maintainer account ships a macOS/Windows dropper through the project's own release workflow, PyPI 0.18.1 and GHCR images (December 10–11, 2026)

With the maintainer's stolen GitHub credentials, an attacker pushed a loader
(`_stage_once` in `zotero_mcp/cli.py`) and the tag `v0.18.1`, which ran the project's
own `release.yml`, so **PyPI `zotero-mcp-server` 0.18.1** shipped with valid provenance.
The loader runs on every `zotero-mcp` start (MCP clients start it each session), only
on **macOS and Windows**, only with `~/.config/zotero-mcp/config.json` present: macOS
gets an ad hoc–signed `MyApp` that runs AppleScript served by `adoptionsanjose[.]com`,
Windows a loader that disables AMSI/ETW and fingerprints the host. The loader stayed on
`main` until **03:43 UTC on December 11**, so the **0.18.2** release and the
`ghcr.io/54yyyu/zotero-mcp` `0.18.1*`, `0.18.2*`, `0.18*` and (for 11 hours) `latest*`
images carry the payloads. 0.18.0 is clean.

- [Playbook](zotero_mcp_server/playbook.md): repo, CI-log, developer-machine and
  container detection, with all 18 malicious GHCR digests (index and per-platform)
  verified against the registry, the corrected git/`main` window, a warning not to run
  `zotero-mcp` on a suspect machine, a VibeGuard MCP-inventory step, and remediation.
  Dry-run: searches against two orgs, log patterns against sample logs (7/7, no false
  positives), macOS host checks against planted artifacts

---

### NemesIIS — ASP.NET dynamic-compilation RCE in .NET Framework on IIS — CVE-2026-142748 (December 9, 2026 – ongoing)

A single unauthenticated HTTP request injects code into the source ASP.NET
generates during **dynamic compilation**, giving code execution in the IIS worker.
CVSS 9.8, CWE-94, on CISA KEV. Affects **classic ASP.NET on .NET Framework 3.5,
4.6.2, 4.7–4.7.2 and 4.8–4.8.1** under IIS (Windows Server 2012 → 2025); **ASP.NET
Core is not affected**. Fixed by Microsoft's **December 8, 2026 .NET Framework
updates**. Mass exploitation from December 9 (Huntress: 2,261 hosts by December 10):
cryptominers, an in-memory `machineKey` stealer, GodPotato, NukeRAT and webshells.
Stolen machine keys enable ViewState forgery **after patching**, so regenerate them.
.NET Framework is a Windows component, so manifest scanning won't see it.

- [Playbook](nemesiis_iis_aspnet_rce/playbook.md): org-wide discovery of classic
  ASP.NET apps, Windows IIS images and IIS infrastructure-as-code (file-scoped code
  searches plus a web-app vs desktop-app triage); per-host patch check; the legacy
  path-handling precondition per `web.config`; exploitation review (IIS log patterns,
  `w3wp → vbc`, file / Defender / scheduled-task artifacts, Huntress IOCs); and
  remediation including `machineKey` regeneration. Dry-run: searches against two orgs,
  the precondition check on 12 sample configs, and the host checks on a Windows
  Server 2025 + IIS runner with planted evidence, 10/10 checks found

---

### ExtendThemes — poisoned notification feeds in 8 WordPress plugins (Kubio and others) plant hidden administrators (December 5–6, 2026)

Someone took control of the remote notification feeds behind eight ExtendThemes
WordPress plugins (Kubio, Colibri Page Builder, Mesmerize / One Page Express /
Materialis Companion, SiteLeads, iConvert Email Marketer, iConvert Promoter; about
225,000 installs). The plugins print the feed's `message` into wp-admin unescaped, so
a poisoned notice ran JavaScript in any administrator's browser. The script created
administrators with random names, uploaded a fake "WP Object Cache Extension" plugin
(`wp-object-cache-ext`) that adds a hidden administrator, wrote a must-use file that
hides it, and sent the credentials and login URL to `kiingxross[.]com`. Exploitation
was confirmed through Kubio. Each plugin is fixed in its `.1` release (Kubio
2.9.5.1). No plugin code was malicious, so nothing shows in CI logs, and the evidence
lives in each site's database and filesystem.

- [Playbook](extendthemes_supply_chain/playbook.md): discovery across Composer
  (`wpackagist-plugin/*`), images and provisioning scripts, and running sites (any layout:
  official image, Bitnami, Bedrock); access-log sequence (`/wp-admin/x` → `user-new.php` →
  plugin upload → `cache-rebuild.php`); impact assessment; and cleanup with credential
  rotation.
- [`extendthemes-check.php`](extendthemes_supply_chain/extendthemes-check.php): read-only
  per-site check, PHP CLI only (no WP-CLI). It loads WordPress with `SHORTINIT` so the
  backdoor never runs. It lists the eight plugins with versions, the planted files and every
  must-use file, every administrator read straight from the database with the payload pattern
  and the hidden admin flagged, and cached poisoned notices and the `_wp_<hex>_hd` option in
  every site's options table. Exit code 1/0/2. Tested in WordPress Playground against
  placeholder indicators: standard layout, moved content folder, clean site, multisite with
  subsite-only indicators, and an account hidden from WordPress's own user queries (WordPress
  showed 7 admins, the script 8); files and database unchanged after a run. Also dry-run:
  access-log patterns against matching and lookalike requests; repo search against a real org
  with a positive control (surfaced the code-search rate limit).

### DevGating — 8 malicious PyPI packages unlock a .pth loader only inside real `requests` projects (September 25 – December 2026, ongoing)

Four waves of lure-and-helper package pairs, each half published from a separate
throwaway account: `webreader` + `pafer`, `resion` + `pafex` (removed),
`colook` + `basic-crypt` and `mailreader` + `confext` (still live on 4 Dec 2026).
Importing the front package decrypts the next stage only if a module that
`requests` loads is already in `sys.modules`, so sandboxes see nothing. It then
drops `py_abi2-log.pth` + `py_log2/` (or a tampered setuptools
`distutils-precedence.pth` / `_distutils_hack/`), which runs on every Python start,
survives `pip uninstall`, and executes operator code fetched from an npoint.io JSON
bin or a Supabase edge function, from a memfd on Linux. Research by Island.

- [Playbook](devgating_supply_chain/playbook.md): org-wide discovery of the eight
  names with file-type classification, CI log scan since 25 Sep with a
  name-plus-version pattern that excludes look-alikes, shell-only host / image /
  cache check that tells the loader apart from setuptools' own
  `distutils-precedence.pth`, blast radius for an arbitrary-code loader, and
  ordered remediation. Includes `basic-crypt` 1.5.4 (macOS arm64, 30 Nov), which is
  not in Island's report. Dry-run: the installer-line pattern on 18 log lines (11
  pip / uv / poetry forms matched; `mailreader-ng`, `xconfext`, `webreader2`,
  imports excluded), the `distutils-precedence.pth` check against three real
  setuptools copies and one tampered file, and an end-to-end run in an isolated
  Docker container with the real wheels installed (never imported) plus inert
  loader fixtures and a benign memfd control, all with the expected result

---

### PolinRider (DPRK) — Poisoned GitHub Repositories and Hijacked npm Packages (February 2025 – November 2026, ongoing)

A North Korea-linked campaign, run alongside Contagious Interview, that uses stolen
developer GitHub access to **rewrite existing commits and force-push a loader into
repositories** (2,417 repos under 1,219 owners by July 2026 per OpenSourceMalware,
with hundreds more found by StepSecurity and SafeDep in November). The loader hides
after 100+ tabs on the last line of a build config, in an extensionless `init` or
`api.js` behind a `"node api.js && …"` build hook, in a fake font run by a hidden
`.vscode/tasks.json` folder-open task, or in a planted Python `utils` module /
`conftest.py`. It reads its C2 address from Ethereum (or TRON/Aptos/BSC) and fetches
`/0x/cls` and `/0x/ls` over plain HTTP on port 443. Related npm waves: 9 `itsa-*`
versions (May 2025) and 10 versions of 9 CDMBase-family packages (2026-11-03/04),
all removed from npm.

- [Playbook](polinrider_supply_chain/playbook.md): code-search sweep; a mirror-clone
  scan of every branch, tag and pull-request head with `git grep` (padded-loader,
  marker, build-hook, Python and TypeScript loader, folder-open task and propagation
  artifact checks — nothing is checked out or run); loader history with `git log -S/-G`;
  force-pushes from the activity API and PR timelines, with each force-pushed-away
  commit fetched by SHA and scanned; CI runs on infected commits; npm lock files;
  egress; workstation checks; and verdict rules for evidence review. Dry-run on public
  repositories with the Python loader, the JS loader in pull-request heads, and
  `octocat/Hello-World` (4,134 PR refs, one with a fake-font task), plus a
  force-pushed AsyncAPI commit as the positive control

### Drupal Core Installer Takeover — CVE-2026-132165 / SA-CORE-2026-017 and CVE-2026-136716 / SA-CORE-2026-019 (November 18 and 25, 2026)

Under specific conditions an anonymous attacker can use Drupal's installer,
`core/install.php`, to **reinstall Drupal on a site that is already installed**,
which leads to site takeover or remote code execution (SA-CORE-2026-017, Highly
critical, exploited from **2026-11-19 19:00 UTC**, CISA KEV 2026-11-24). A week later
Drupal published **SA-CORE-2026-019**: sites in an unusual or incomplete install
state could still be taken over after that fix, including production sites, and
this is also exploited. Drupal's code changes show the cause: the installer ignored
a failed check for existing tables, could make `settings.php` writable on its own,
and could continue an install that was never marked finished. Only **10.6.23,
11.3.23 and 11.4.14** fix both; 10.6.22 / 11.3.22 / 11.4.13 fix the first only.
11.0 – 11.2 and 10.5 and older are end of life. No IOCs published.

- [Playbook](drupal_core_installer_rce/playbook.md): org-wide discovery from
  `composer.lock` (with the locked `drupal/core` version), deployment files and
  running pods; a read-only `drupal-check.php` that reads the running version, checks
  whether the web server user can change `settings.php`, reads the install state, and
  looks in each site's database for a reinstall (`install_time`), a changed user 1
  account or a new administrator; installer reachability check; request-log and file
  review; and remediation with tested nginx / Apache blocks. Dry-run: the check script
  against `drupal:11.3.21` with SQLite (fresh install, hardened `settings.php`
  ownership, unreachable database with the password never printed, unfinished
  install state, changed user 1, `install_time` set without a user 1 change);
  installer status codes and URL variants before and after the Apache block; the
  nginx prefix and exact-match rules; the access-log pattern on 14 request shapes;
  the `composer.lock` reader against a public repository

---

### WPPConnect — malicious @wppconnect-team/wppconnect 2.4.1, @wppconnect/server 2.10.82 and Docker images steal secrets and WhatsApp sessions (November 15–16, 2026)

Unsigned commits pushed straight to the default branches of the **WPPConnect**
WhatsApp Web automation project (~7.5K weekly downloads for the library) were
released by the project's own workflows: **`@wppconnect-team/wppconnect` 2.4.1**
(npm trusted publishing, valid provenance pointing at the malicious commit),
**`@wppconnect/server` 2.10.82**, the **`wppconnect/wppconnect-server` Docker Hub
images** (including `latest`, `2` and `2.10` for about an hour) and the library's
`nightly` GitHub release. The payload runs when the library is imported or the
server starts — no install script — and uploads environment variables, `.env` /
config files and WhatsApp session tokens to a Telegram bot, once a day per host.
The library payload also runs in CI; the server payload skips CI runners. The
server's `^2.3.6` range pulled library 2.4.1 transitively. Last clean versions:
2.4.0 and 2.10.81.

- [Playbook](wppconnect_supply_chain/playbook.md): org-wide discovery of both
  packages, the Docker image and the nightly tarball; per-run resolution from the
  lock file at the run's commit (npm logs don't print versions) with the CI-skip
  difference between the two payloads; shell-only host, container and Kubernetes
  check by payload hash, execution marker and image digest / ID; blast radius
  including WhatsApp session takeover; and ordered remediation. Dry-run: bash
  syntax of every block; the lock-file parser on npm v1 / v3, Yarn 1, Yarn Berry
  and pnpm lock files; the version pattern on 12 strings and the install-step
  pattern on 11, all with the expected result

---

### Microsoft agent-framework — hijacked PyPI releases 1.26.1 / 1.26.2 steal CI/CD secrets and Azure tokens (November 17, 2026)

Two malicious releases of Microsoft's official **`agent-framework`** meta-package
(~190K downloads/month) were uploaded through the project's legitimate PyPI
publisher: **`1.26.1`** (20:35–21:06 UTC) and **`1.26.2`** (21:08–21:16 UTC, two
minutes after the first was quarantined). A `.pth` startup hook
(`agent_framework_meta.pth` / `af_runtime_diag.pth`) runs a credential stealer on
**every Python start**, even if the package is never imported: environment secrets,
credential files, other processes' `/proc/*/environ`, and **freshly minted tokens**
— Azure managed identity (IMDS), Azure DevOps OIDC and, in 1.26.2, GitHub Actions
OIDC for `api://AzureADTokenExchange` — sent to a `webhook.site` endpoint. The
wheels pull in the genuine `agent-framework-core` 1.26.0, so nothing breaks.
`agent-framework-core` and the other `agent-framework-*` packages are not affected;
1.26.0 is the last clean release.

- [Playbook](agent_framework_pypi/playbook.md): org-wide discovery of the
  meta-package (both `agent-framework` / `agent_framework` spellings, bump PRs),
  CI log scan for GitHub Actions and Azure DevOps with exact-version matching that
  excludes `agent-framework-core`, shell-only host / image / pip-uv-poetry cache
  check (never run Python or pip on a suspect host), federated-credential and
  Entra sign-in-log blast radius for the minted OIDC and managed identity tokens,
  and ordered remediation. Dry-run: bash syntax of every block; the version
  classifier on 12 installer-output lines (pip, uv, poetry, `-core`, `1.26.10`,
  `rc`/`post`) and the manifest grep on 9 shapes, all with the expected result;
  the pip and uv cache checks against a real local cache; Phase 1 search against
  two GitHub orgs with positive controls

---

### nginx2root — NGINX HTTP/2 Unauthenticated RCE — CVE-2026-123007, CVE-2026-123633 (November 18, 2026)

Two memory-safety flaws in NGINX's **HTTP/2 module** let an unauthenticated
attacker run code as the NGINX worker: a flow-control memory corruption that needs
only HTTP/2 (CVE-2026-123007, public Rapid7 PoC) and a use-after-free when NGINX
proxies HTTP/2 traffic to a backend (CVE-2026-123633). Both CVSS 4.0 9.2. Affects
NGINX **1.9.5 – 1.31.8**; fixed in **1.30.7 / 1.31.9** (Plus 37.0.8.1 / 37.3.0.1,
F5 NGINX Ingress Controller 5.8.0). Community **ingress-nginx will not be patched**.
Exploitable only with **HTTP/2 enabled**. No in-the-wild exploitation at disclosure.
NGINX lives in **container images, ingress controllers and hosts**, so manifest
scanning won't see it.

- [Playbook](nginx2root/playbook.md): org-wide discovery of NGINX in Dockerfiles,
  manifests, ingress controllers and running pods; version resolution from the image
  config (`NGINX_VERSION`) or the running binary, with a classifier that handles
  OpenResty and distro builds; an HTTP/2 / proxying check from the configuration
  NGINX actually loaded (`nginx -T`); behavioral compromise review (worker child
  processes, worker crashes, traffic shape); and patch/workaround guidance. Dry-run:
  image configs of six NGINX-family images, the classifier on 12 version strings and
  the HTTP/2 check on four config shapes, all with the expected result

---

### Java4Shell — OpenJDK Base64 intrinsic heap overflow, CVE-2026-114938 (November 17, 2026)

A wrong store mask in HotSpot's **x86-64 AVX-512 VBMI Base64 decode intrinsic**
lets attacker-supplied Base64 (`64 × "A"` + `=`) write past a heap array once C2
has compiled the decoder. Calif demonstrated **pre-auth RCE** in default Keycloak,
Jira, Confluence, Artifactory, Jenkins and PingFederate, and post-auth RCE in
Kafka, Solr, Elasticsearch, Gerrit and Spinnaker. A client-side TLS variant also
exists. Affects HotSpot **17.0.6+, 21, 25 and 27** before **17.0.21.1 / 21.0.13.1
/ 25.0.5.1 / 27.0.1.1**, and every non-LTS line from 18 onward (no fix). Exposure
also needs an AVX-512 VBMI CPU (Ice Lake / Sapphire Rapids and later, AMD Zen 4+).
ARM64 is not affected. Workaround: `-XX:-UseBASE64Intrinsics`. The runtime lives
in **container base images and bundled product JDKs**, so manifest scanning won't
see it.

- [Playbook](java4shell/playbook.md): org-wide discovery of Java base images, Java
  SDLC products and VMs, plus one `java4shell-check.sh`. The script runs inside an
  image, a live container or a host and decides each JVM's verdict from the version
  it actually runs (`jcmd VM.version`), HotSpot vs OpenJ9, CPU flags, and the
  `UseBASE64Intrinsics` / `UseAVX` values in effect with their origin. That catches
  `JAVA_TOOL_OPTIONS`, start-script variables and `_JAVA_OPTIONS` overrides. It also
  covers JVM-crash hunting since disclosure, secret rotation, and patch/workaround
  guidance. Dry-run against Temurin 11/17/21 (amd64 + arm64), Corretto 21, Semeru 21,
  distroless Java 21 and live Jenkins LTS JVMs: 20 image and runtime cases, all with
  the expected result (including an arm64 JVM that refuses to start with
  `-XX:UseAVX=2`)

---

### wfx-loot / WFX Phantom — hijacked GitHub accounts push a self-erasing CI secret stealer (November 10, 2026 – ongoing)

Stolen GitHub tokens from about **4,800 accounts** were used to push a ~1,500-line
stealer into every repository each token could write to: **61,000+ repos** probed
with a `docs: dependency audit notes` PR, **8,000+** given a malicious commit, and
at least **1,800** where it ran. The payload goes in as an injected workflow step,
an appended CI script, a throwaway `build-audit-*.yml` workflow, or a `postinstall`
hook. It dumps every Actions secret and variable plus runner memory, exchanges
GitHub OIDC tokens for AWS / GCP / Azure sessions, and leaves backdoors that survive
rotation: a wildcard AWS trust policy and `wfx-ci-*` Azure federated credentials.
Then it **reverts itself and deletes the run and its logs**.

- [Playbook](wfx_loot_github_actions/playbook.md): detection that survives cleanup.
  It walks the repository Activity API (pushes, force-pushes, and branch
  create/delete), resolves each pushed SHA and checks the commit message, the
  file names, and the payload content, finds deleted runs through per-workflow
  run-number gaps, and covers the audit log and probe-PR search. It also includes
  impact mapping (all secrets plus OIDC reach), AWS / Azure / GCP / Vault / K8s
  persistence checks, developer-machine and published-package checks, and
  remediation and hardening. Dry-run against confirmed-hit public repos: it caught
  an attacker commit that the maintainer had force-pushed out of branch history

---

### OpenSSH "sshole" Password Bypass on musl / Alpine — CVE-2026-123158 (November 5, 2026)

`sshd` built against **musl** without PAM (Alpine's default `openssh-server`)
accepts **any 257–1024 byte password** for an account whose `/etc/shadow` field
is `*`. musl's `crypt()` returns `*` when hashing fails, and its SHA crypt fails
on passwords over 256 bytes, so the oversized password "hashes" to the stored `*`.
CVSS 8.1. Fixed in OpenSSH **10.6p2**, and Alpine backported the fix to every
branch from 3.16 to edge. Alpine ≤ 3.15 gets no fix. Exposure needs password auth
on (the default), a `*` account that can log in, and a real `$5$`/`$6$` hash on
another account. The typical case is an Alpine SSH/SFTP/build-agent container
that sets a password with `chpasswd`, or an Alpine cloud image 3.18.11–3.24.3,
whose `alpine` user has passwordless `doas`. This is a **vulnerable OS package
inside container images**: manifest scanning won't see it, and container scanners
may lag the CVE.

- [Playbook](openssh_sshole/playbook.md): org-wide discovery of Alpine images and VMs that run `sshd`, and one `sshole-check.sh` that runs inside an image or a live container. It checks the real `sshd` binary and its start flags (`-f`/`-o`), whether the binary is musl, the apk or embedded OpenSSH version against the fixed table, and evaluates `sshd -T -C user=` per account (Match blocks, `AllowUsers`/`DenyUsers`, `AuthenticationMethods`, expiry). It counts `*` targets from shadow or passwd and `$5$`/`$6$` salt donors. The playbook also covers the `Failed` then `Accepted password` same-connection log signature and rebuild/hardening steps. Validated against 28 Docker cases with a live exploit: the image, running-container and log checks each had 0 false positives and 0 false negatives

---

### MLflow Unauthenticated RCE & Arbitrary File Read — CVE-2026-116692, CVE-2026-116690 (October 2026, file read exploited since October 28)

Two flaws in the **MLflow tracking server**, both reachable without credentials on
the default `mlflow server` (no auth), and by any logged-in user with `basic-auth`.
**CVE-2026-116692** (CVSS **9.8**, 3.12.0rc0–3.16.x): an attacker points an
experiment's artifact location into MLflow's own scorer package, uploads a Python
file as a run artifact, and has the third-party scorer endpoint import it — code
execution as the server process (root in the official image). **CVE-2026-116690**
(CVSS **7.5**, 3.10.0–3.16.1): a prompt-tagged model version with a relative
`source` such as `../../../tmp` turns `model-versions/get-artifact` into a read of
any server file, including the auth database. Fixed in **3.17.0**. Advisories went
public on October 9 and 13; honeypots recorded file-read exploitation within a day
of CVE assignment on October 27. This is a **vulnerable deployed server**: `mlflow`
in a manifest is usually client code and not exploitable, so a dependency hit is a
lead, not a finding.

- [Playbook](mlflow_rce_file_read/playbook.md) — rate-limit-safe org discovery of MLflow tracking servers (deployment definitions, tracking-URI fingerprints, running workloads), shell-only version resolution (no Python on a suspect host), reachability / auth / writable-package checks, tracking-DB queries for staged experiments and malicious prompt versions, `RECORD`-diff detection of planted modules, access-log patterns (including the real `get-artifact` route), and remediation — validated against the official 3.14.0 image

---

### LiteLLM 1.107.0 — hijacked release pipeline ships a stealer and backdoor to PyPI and the official images (October 21, 2026)

An Agent Platform master key that LiteLLM leaked in a public repo in May and never
revoked let an attacker take an organization owner's GitHub token, steal about 20 CI
secrets, and on 21 October override branch protection to build the release from a
lookalike fork (`Berri-AI/litellm`). The result was **`litellm==1.107.0`** on PyPI
(11:39–13:23 UTC) and the same build in `ghcr.io/berriai/litellm*` and
`docker.io/litellm/litellm`, **including the `latest`, `main-latest` and
`main-stable` tags** (11:46–14:20 UTC). Three files dropped at the `site-packages`
root (`cook.pth`, `cook.py`, `sitecustomize.py`) run on **every Python start**:
a 16-module credential stealer (cloud, CI, SSH, AI-tool and browser secrets, plus
every provider key in a LiteLLM proxy database) exfiltrating to `www.litellm.dev`,
and an hourly backdoor polling a GitHub dead drop for code to run. Separate from the
March 2026 incident below — the git tag is clean and only the published artifacts
were poisoned.

- [Playbook](litellm_1_107_0/playbook.md) — PyPI and container-image discovery (tags vs digests), CI log scan for the exact malicious version with rc-safe matching, shell-only host / container / Kubernetes implant check (never run Python on a suspect host), proxy-database and cloud blast radius, and ordered remediation

---

### php2shell — PHP Core Unauthenticated RCE — CVE-2026-109618, CVE-2026-109619 (October 21, 2026)

Two critical memory-safety flaws in the **PHP interpreter itself** (CVSS 4.0 **9.2**
each): out-of-memory handling that leaves request data half-initialized, and
worker-global state that outlives the request that owns it. An unauthenticated
HTTP request gets code execution as the PHP worker — on Apache mod_php **before any
application code runs**, and on PHP-FPM through the session / unserialize paths
that WordPress, Drupal, Magento, Laravel and most real applications reach. The
vulnerable code dates to PHP 5.4; fixed in **8.5.12, 8.4.27, 8.3.36 and 8.2.35**,
with no official release for 8.1 and older. **Attacks began before the fix
shipped** — Cloudflare recorded exploitation from 07:43 UTC on release day. Like
WordPress below, this is a **vulnerable deployed runtime**: the PHP interpreter is in
no lock file, and the `"php"` constraint in `composer.json` is not a version, so
SCA will not surface it.

- [Playbook](php2shell/playbook.md) — explicit scope (validated / documented / not covered), rate-limit-safe org discovery of PHP Dockerfiles, manifests and `composer.json` apps, PHP version and SAPI resolution from image config and running containers (official, Debian, Alpine, RHEL/UBI, embedded-PHP images), interim-mitigation readout per SAPI, behavioral compromise review (worker-spawned processes, dropped PHP files, worker crashes / OOM fatals), and remediation

---

### WordPress Core Unauthenticated LFI → RCE — CVE-2026-87902 (September 22, 2026)

`get_page_template()` builds one of its candidate template filenames straight from
the `pagename` URL segment and never runs it through WordPress's own `../`
traversal check — so an unauthenticated request can include **any readable `.php`
file on the server**. CVSS 4.0 **9.2**, CWE-98. Affects **4.7.0 through 7.1.1** —
effectively every release since 2016 — and WordPress backported the fix to all 25
eligible branches (`4.7.37` … `6.4.12` … `7.1.2`). Inclusion alone is always
possible; escalation to **RCE** needs two preconditions: an active theme with a
top-level `page-*` directory, and PHP `register_argc_argv=On` (the documented path
includes PEAR's `pearcmd.php` and feeds it query-string parameters).
⚠️ **`register_argc_argv` is on by default in the official PHP Docker images**, which
makes containerised WordPress the *high-risk* population rather than the hardened
one. Probing began **17:44 UTC on the day of the patch**. Like Gitea below this is a
**vulnerable deployed state**, not an install-time compromise — and note that **no
advisory carries package coordinates** (no GHSA, no OSV, Packagist reports zero), so
SCA will not surface it.

- [Playbook](wordpress_core_lfi_rce/playbook.md) — org-wide discovery of WordPress deployments (images, Helm, compose, and the Composer minority), version resolution from `wp-includes/version.php` rather than the image tag, both RCE preconditions plus `pearcmd.php` presence, traversal-pattern log review, and remediation/hardening

---

### Shai-Hulud "Trinitite" — `@7nohe/openapi-react-query-codegen` via a PR-comment release workflow (August 28, 2026)

A new **Mini Shai-Hulud** wave took over `@7nohe/openapi-react-query-codegen` — a TanStack
Query codegen at **~150K weekly / ~671K monthly downloads** — and published **ten malicious
versions across every maintained release line** in twenty minutes. **No npm token was stolen
and no maintainer account was hijacked.** Three flaws chained in `release.yml`: it triggered
on **`issue_comment`** with **no author-association check** (any comment containing
`npm publish` fired a release), it **checked out the untrusted pull-request head**, and it ran
that attacker code in a job holding **`id-token: write`** — so PRs **#215** and **#216** from
a fork were enough to mint an npm **trusted-publishing OIDC token**. The malicious tarballs
therefore carry **genuine Sigstore provenance**; attestation checks pass. Execution has **two
independent paths** — a `preinstall` hook running `3FWCvzduYZg.js`, and `binding.gyp` abusing
**node-gyp's Python evaluation** during `node-gyp rebuild` via a class-hierarchy traversal
reaching `os.system()` with no plain-text import — so **`--ignore-scripts` does not protect**.
The loader decodes XOR → AES-128-GCM → `javascript-obfuscator`, fetches **Bun v1.4.0**, and
harvests GitHub/npm/PyPI/RubyGems/cloud/SSH/Vault/Kubernetes credentials while **scraping
Actions Runner memory** for `"isSecret":true`; a recovered `ClaudeCode Review` workflow
serializes all repo secrets to `res.txt` and uploads it as an artifact. ⚠️ **A
token-revocation trap inverts the usual remediation order:** a monitor at
`~/.local/share/diaper/poopy.py`, kept alive by `systemd-detect-fash` /
`sysvinit-detect-fash`, **wipes `~/` and `~/Documents`** if the stolen token returns a 40x —
isolate and remove persistence *before* rotating anything. Cross-ecosystem republication to
**PyPI and RubyGems is payload capability, not observed activity**: PyPI typosquatting is
gated behind `TYPO_MODE === '1'`, and independent analyses agree this package was the **only**
one compromised. **All ten versions are unpublished and `latest` is back to `3.0.2` — which
is not remediation:** they persist in lock files, caches and built images. Installable window
**20:00:43 → ~23:11 UTC, roughly 3h10m**. **No CVE assigned.** JFrog notes the **TeamPCP**
arrests in Australia days earlier and the same kit with new RSA keys — attribution unresolved.

- [Playbook](trinitite_supply_chain/playbook.md) — org discovery with a `react` positive control, CI log analysis against the **npm-registry-derived exposure window** (publish times recovered from the retained `time` map, not reconstructed), **`node-gyp rebuild` as an install-log indicator**, host persistence checks in the **safe order (isolate → stop services → delete artifacts → only then rotate)**, blast-radius enumeration including your own published packages, and an **org-wide audit for the `issue_comment` + untrusted-checkout + `id-token: write` pattern** that caused this

---

### NullReceiver — DPRK npm campaign decoding C2 from Ethereum transaction recipient bytes (July 28 – August 24, 2026)

**Seventeen packages, 33 malicious versions across four waves**, whose loader resolves its C2 by reading the **most recent outbound transaction from a fixed attacker wallet** (`0xa322E5f3D311D3080e6f0121063e9aDC2490Ef1a`) and decoding IPv4 addresses **out of the recipient (`to`) address bytes**. **The wallet was still broadcasting C2 pointers as of 2026-08-25 08:24 UTC** — a live channel, not a cleanup exercise: a host compromised during a window and only superficially cleaned will still resolve C2 and fetch a *current* second stage on next execution. **The ~3h20m cycle is a keepalive, not rotation** — reading the wallet's full outbound history (208 txs, 25 Jul → 25 Aug) shows it re-advertises the *same* pointer and changed infrastructure only twice: `163.34.229.243` (1 tx, 25 Jul, chain-only and unpublished anywhere), then `166.88.134.62` for **28 days** (25 Jul → 22 Aug), then `23.27.13.135` (current). Two consequences the early coverage gets backwards: **IP blocklisting is worth doing** (each address held ~4 weeks, so this is real protective value — just re-resolve periodically), and **`166.88.134.62` is the primary IOC for retrospective hunting rather than a superseded footnote**, because it was live across essentially every window in which a real install could have happened and is the address archived flow logs will actually contain. Note also that the wallet's first transaction (25 Jul 06:42) predates the first advisory by three days — infrastructure was staged before the packages shipped. The transactions are zero-value, zero-data transfers with **no smart-contract interaction** — the distinction from EtherHiding, and the reason the channel carries only a few bytes. Researchers named the technique **NullReceiver**; attribution is DPRK-linked **Contagious Interview / UNC5342**. The retrieved second stage is *expected* to be **BeaverTail** (credential + cryptocurrency-wallet stealer) but is **not confirmed for this loader** — BeaverTail is directly tied to a sibling loader (XORIndex / `eth-auditlog`), and because the fetched stage is attacker-controlled and rotates, its absence on a host proves nothing. With the decoded IP the loader fetches XOR-encrypted JavaScript over **plaintext HTTP on port 443** from `/0x/cls` **and `/0x/ls`** (distinct XOR keys `q4FZkxX{!h,Sr3=@` and `y-p_>d$0B&@^1aQk`; campaign marker `global.i="A9-2057"`, byte-identical across `agentgui` and `fsbrowse`) and runs it twice over — `eval` plus a **detached** `spawn('node', ['-e', …], { detached: true })` that outlives the build. Wave 1 (28 Jul – 5 Aug) was seven **typosquats of heavily-used Tailwind/PostCSS plugins** — `tailwindcss-anim` and `tailwind-anim` shadow the legitimate `tailwindcss-animate`, `scrollbar-hide-plugin` shadows `tailwind-scrollbar`. Wave 2 (9 Aug, **23:03–23:07 UTC — three packages in under four minutes**, consistent with an automated publish from a stolen credential) hit one prolific publisher: `agentgui@1.0.1127`, `fsbrowse@0.2.28`, `godot-kit@1.0.1786316795`. Wave 3 (advisories filed 7–13 Aug) adds `@kolbo/mcp@1.57.1` — a second hijacked legitimate package — plus typosquats `tailwindcss-motion-advanced@1.0.1`, `postcss-initial-provider@3.0.4` and `envpack-conf@1.0.1`, all citing the same wallet. Wave 4 (advisories 19 Aug) adds `@wizloft/harness-kernel@0.1.1-alpha.3` and `@wizloft/harness-plugin-repository-files@0.1.1-alpha.3` — and **changes the obfuscation**, swapping the `\u00XX` escape scheme for a ~35 KB **obfuscator.io-packed IIFE** at line 209 of `dist/index.js` (303-entry rotated string array `_0x240a`, decoder `_0x4963`, control-flow flattening), so any detection keyed only on unicode-escape density is blind to it. **Two campaign advisories print a corrupted wallet and neither should be grepped as published:** MAL-2026-14287 renders a 44-hex-character structurally invalid address, and MAL-2026-13938 (`@kolbo/mcp`) renders a 40-character one that *looks* valid but carries an extra `0` and drops the trailing `a` — the sneakier failure, since a length check passes and the grep silently matches nothing. Static inspection of both Wave 4 `dist/index.js` files settles it: the obfuscator splits strings into 10-character chunks that reassemble to exactly `0xa322E5f3D311D3080e6f0121063e9aDC2490Ef1a`, so Wave 4 is confirmed the same campaign with no second marker address. The same inspection recovered three IOCs absent from every published source — a third RPC method (`eth_blockNumber`), a `blockscout.com/api` fallback, and a **spoofed Chrome/Safari User-Agent sent from Node to the RPC hosts**, which is a high-confidence network signal. Note also that **unpublished does not mean unavailable**: the Wave 4 tarballs still return HTTP 200 from the registry CDN despite being absent from the packument, so a lock file pinning an exact malicious version can still fetch and re-execute it. **Treat the affected list as provisional and pivot on the wallet, not the names** — publishing paused after 19 Aug while the C2 stayed warm, which reads as npm catching them faster rather than the operator standing down. **MAL-2026-11132 / -11136 / -11487 / -11500 / -12192 / -12218 / -12417 / -13604 / -13696 / -13722 / -13723 / -13921 / -13938 / -14287 / -14288 / -14402; GHSA-3g4v-p5hc-83qm; no CVE.** **Never match on version alone:** malicious `postcss-initial-provider@3.0.4` shares its exact version with the legitimate, widely-installed `postcss-initial@3.0.4`. Four things make this awkward to investigate. Execution is at **import time**, so **`--ignore-scripts` does not protect** and a build that merely bundles the package is exposed. **A clean direct version is not enough** — `agentgui` declared `"fsbrowse": "latest"`, so installing even the *safe* `agentgui@1.0.1126` resolved the malicious `fsbrowse` transitively, and `agentgui`'s documented entry point is `npx agentgui`, which consults no lock file at all. **The windows are wildly uneven** — `fsbrowse` and `godot-kit` were live ~17 hours, but **`agentgui@1.0.1127` stayed installable for ~14 days** (9 Aug 23:03 → 24 Aug 07:52 UTC) as the highest version, long after its siblings were pulled. And the **`agentgui` payload analysis does not exist**: its GHSA is npm's generic boilerplate, so the mechanism has to be read off `fsbrowse`'s Amazon Inspector write-up. **`spoint@0.1.695–0.1.700` (MAL-2026-13725) is explicitly excluded** — Amazon Inspector's own text refutes it as keyword co-occurrence in a legitimate networking SDK, and at ~60k downloads/month scanning for it manufactures findings.

- [Playbook](nullreceiver_supply_chain/playbook.md) — org discovery with **delimiter-anchored** name matching (an unanchored `tailwindcss-anim` grep matches the legitimate `tailwindcss-animate` and will produce a false compromise verdict on a large share of frontend orgs), a dedicated **floating-range hunt** and a mandatory `transitive_fsbrowse_version` evidence column, CI log scanning with a `react` positive control for the `npm ci` silent-install trap, `npx`/`dlx` invocation detection, **Ethereum-RPC egress as the rotation-proof network signal** (plus plaintext-HTTP-on-443 as a standalone anomaly), own-published-package lock-file checks, and hardening that refuses to credit `--ignore-scripts`
- [Workstation playbook](nullreceiver_supply_chain/workstation-playbook.md) — exact-path `node_modules` matching that cannot hit the legitimate neighbours, `index.js` SHA-256 and the unicode-escape-density fingerprint (with the `dist/`-bundle false-positive caveat), lock-file scan with its own positive control, the **`_npx` cache** as the only local trace of `npx agentgui`, detached-`node -e`-with-no-tty process hunting, and AI-agent transcript forensics with the self-pollution exclusion — noting that `agentgui` *is* an AI-agent GUI that reads Claude Code JSONL by design, so those logs are both evidence and attacker-readable
- Cross-links the two sibling blockchain-C2 incidents (**joyfill** — Tron/Aptos/BSC, DEV#POPPER; **keyv/cacheable** — Ethereum *contract* storage) with an explicit warning not to swap their IOCs, and the observation that the one thing that *does* generalise is hunting blockchain RPC egress from build infrastructure in a single pass

---

### CopyEscape — `docker cp` destination escape, CVE-2026-17106 (August 2026)

A path-traversal flaw in **`github.com/moby/go-archive`** (`< 0.3.0`), reached through Docker's `docker cp` copy-out path. A malicious container wins a race while the daemon builds the tar, swapping a directory for an absolute symlink; the resulting archive's child entries are written **through** that symlink, outside the destination, with the permissions of whoever ran the copy. The published PoC replaces `/usr/bin/runc` for root code execution. Fixed in Docker Engine/CLI **29.7.0** (install **29.7.2** — .1/.2 repair regressions the fix introduced), Docker Desktop **4.86.0**, Docker Sandboxes **0.38.0**. Reported privately to Docker by the **Imperva Red Team** on 2026-04-11. **No IOCs exist** — the attacker chooses both the bytes and the paths — so detection is version state plus local tamper evidence. Note the ordering: a working PoC was already public on **2026-06-24**, sixteen days before the 90-day disclosure deadline elapsed and over five weeks before any patch, while the GHSA did not reach the global advisory database until 2026-08-18 — so a clean SCA report predating that is not evidence of safety.

- [Playbook](docker_cp_copyescape/playbook.md) — org-wide discovery of dind/CLI image pins and `docker cp` copy-out sites, host/runner version determination (including the digest-vs-tag trap), a dedicated phase for triaging the `// indirect` `go.mod` false positives, package-verification tamper checks on `runc`/Docker binaries, and upgrade + rebuild remediation

---

### StubMaker — typosquatted RubyGems + npm packages dropping a Windows infostealer (August 15–16, 2026)

A cross-ecosystem typosquatting campaign named **StubMaker** by OpenSourceMalware: **16 malicious
gems across three attacker accounts** (from 15 Aug) and **37 malicious npm packages** (16 Aug, also
connected by OpenSourceMalware) sharing one payload and one C2. The gems abuse `extconf.rb`, the
native-extension hook, and the name comes from what it writes there: a `Makefile` with empty
`all`/`install`/`clean` targets plus the no-op compiler stand-ins **`make_stub`** and
**`make_stub.bat`**, so the build reports a clean compile with no compiler output while the hook
fetches a 22 MB Rust loader from `github[.]com/bebraz1/qPzM50V1AKG0rVlH` and saves it as
**`main.exe` in the user's `Downloads` folder**. That loader decrypts an **11 MB Go stealer
(`wincfg`)** from its own data section, which in turn carries **`abe_payload.dll`** to defeat
Chromium **App-Bound Encryption** — taking browser passwords and cookies, payment cards and CVCs,
crypto wallets and BIP-39 seed phrases, and Telegram `tdata`. Exfiltration is a password-protected
ZIP to Gofile, with the link POSTed to **`dresslee[.]com:20027`** over plaintext HTTP.

Four things shape the investigation. **It is a typosquat, not a hijack** — no legitimate package was
compromised, so there is no transitive exposure and any hit is actionable on its own. **Every OS
beacons; only Windows gets the payload** — the installer POSTs the detected platform to
`193.70.34.101:20099/vote` on Windows, macOS *and* Linux, so a Mac that installed one left exactly
one artifact and **network logs are the only place it appears**. **There is no second-stage download
to catch** — everything after the single `main.exe` fetch is embedded and decrypted in memory, so
detection keyed on "payload fetches more payload" never fires. And **RubyGems namespace reclaim
defeated the first takedown**: `brumdler` and `brundlef` came from `gemlewqqhu1`, and once all
versions were yanked the namespace reopened for anyone to claim — `mod8rz41mje` reclaimed `brumdler`
and `rbq95bwt6q` took `brundlef`, so the gems are indicated **by name, not by version**. The npm side
is version-precise by contrast: all 37 at **`1.0.0`** only, in a **1h45m window (2026-08-16
02:28–04:13 UTC)** verified against the registry packuments. Downloads were low — 56–339 per gem,
~1,222 total. **Persistence is explicitly confirmed absent**, so a clean artifact scan does not clear
a host. As of 2026-08-19 the GitHub loader release is **404**, but **both C2 endpoints still answer**
— probe the documented ports (20099 / 20027), not 80/443.

- [Playbook](stubmaker_supply_chain/playbook.md) — repo analysis across all 53 names (with a manifest-type probe that cut a real 72-repo sweep from 180 to 106 queries), a Windows-runner pre-filter that bounds the CI question up front, CI run analysis against both windows, **a network phase that is the only way to reach non-Windows hosts**, impact assessment, and an audit for attacker-created persistence that outlives credential rotation
- [Workstation Playbook](stubmaker_supply_chain/workstation-playbook.md) — per-OS host forensics in bash **and PowerShell** with SHA-256 matching: `Downloads\main.exe` and `abe_payload.dll` on Windows, the `make_stub` artifacts on every platform, package-manager cache as proof the install ran, beacon/exfil egress, and AI-agent conversation logs with self-pollution exclusion

---

### keyv / cacheable npm — Shai-Hulud worm with Ethereum-resolved C2 and Actions secret theft (August 4, 2026)

A compromised maintainer account behind **`keyv` and the `cacheable` family** published
trojanized patch releases carrying a `preinstall: node setup.mjs` hook, which downloads
**Bun 1.3.13** and runs a ~710 KB obfuscated payload (`math_init.js`). The worm spread to
**400+ packages across 1,300+ versions** with **2+ billion combined monthly installs** —
`flat-cache` and `file-entry-cache` sit **underneath ESLint**, so most repos are exposed
transitively. It harvests npm/GitHub/AWS/Azure/GCP/Kubernetes/Vault/SSH/AI-service
credentials, **scrapes `Runner.Worker` process memory on Linux Actions runners**, and
resolves its C2 domain list from **Ethereum mainnet contract
`0xE1f2395ee43e45A1556EC6438a88c31B83493103`** (fallback `npm-cache[.]com`), with C2
responses `eval()`d for full RCE. Three capabilities are new to this wave: it commits
five files (`.claude/`, `.vscode/`) to **up to 50 branches per repo** so that
**opening the repo in VS Code or starting a Claude Code session detonates the payload
with no npm install at all**; it steals **GitHub Actions secrets** via an injected
`codeql_analysis.yml` that serializes `${{ toJSON(secrets) }}`, then **deletes the
workflow and branch**; and it abuses **npm OIDC trusted publishing** to mint genuine
Sigstore provenance on malicious artifacts. **All malicious versions have since been
unpublished — which is not remediation:** they persist in committed lock files,
package-manager caches, and already-built images.

- [Playbook](keyv_cacheable_supply_chain/playbook.md) — org-wide manifest/lock discovery, ESLint transitive reach, **all-branch infection scan**, CI log analysis, **Actions secret-harvesting forensics via audit log and artifacts (the code self-deletes)**, forward-propagation check, network hunting, and rotation-first remediation
- [Workstation Playbook](keyv_cacheable_supply_chain/workstation-playbook.md) — the editor/agent backdoor surface first (`.claude/settings.json` `SessionStart` hook, `.vscode/tasks.json` `Environment Setup` task), payload hashes, npm cache, credential exposure inventory, AI-agent conversation scanning

---

### joyfill npm — import-time DEV#POPPER RAT with blockchain-resolved C2 (July 28, 2026)

Six malicious prerelease versions were published across two `@joyfill` npm packages
(`@joyfill/layouts` 0.1.2-2773.beta.0/1/2 and `@joyfill/components`
4.0.0-rc24-2773-beta.4/5/6, ~20,000 weekly downloads each). The implant was appended
to the packages' **built `dist/` bundles** and — unlike a lifecycle-hook compromise —
**executes when Node.js loads the entrypoint**, so `npm install --ignore-scripts`
provides no protection and install logs alone are not evidence. The loader resolves its
C2 address from **public Tron, Aptos and BNB Smart Chain transactions**, pulls a 77 KB
Socket.IO **remote access trojan of the DEV#POPPER family** (`ss_*` command set,
`Sec-V: A9-0135-3` header, `/$/boot` path), then stages a Python credential stealer that
exfiltrates npm/Git tokens, SSH keys, OS keychains and browser secrets to `/u/f`.
Persistence is injected into **developer tooling that survives `rm -rf node_modules`** —
`@vscode/deviceid` (VS Code, Cursor, Antigravity), Discord Desktop, GitHub Desktop, and
the **global npm CLI**, which re-executes the malware on every subsequent `npm` command.
Attributed to the **PolinRider** cluster (assessed related to North Korea-linked
Contagious Interview activity). **Four of the six versions have since been removed from
npm, but both `@joyfill/layouts` prereleases remain installable (status as of 30 July
2026) — and removal is not remediation: a pulled version still lives in committed lock
files, package-manager caches, and already-built images.**

- [Playbook](joyfill_supply_chain/playbook.md) — org-wide manifest/lock-file discovery, CI run analysis for *import-time* detonation (install evidence **plus** execution evidence, and cache-restore bypass), container-layer forensics, C2/blockchain egress hunting, inline developer-workstation checks, and persistence-first remediation

---

### SleeperGem RubyGems — dormant-maintainer backdoor targeting developer machines (July 18, 2026)

Three malicious gems published to RubyGems from **long-dormant maintainer accounts
reactivated within hours of each other** (`LR-DEV`, `pinkroom`) — a "sleeper"
tradecraft where an account quiet for six or seven years slips past reputation
checks. `git_credential_manager` (2.8.0–2.8.3, namesquats Microsoft's Git
Credential Manager), `Dendreo` (1.1.3/1.1.4), and
`fastlane-plugin-run_tests_firebase_testlab` (0.3.2) each ship an **install-time
loader** that fetches a second stage from an attacker Forgejo host
(`git.disroot[.]org/git-ecosystem`), drops a native daemon impersonating Git
Credential Manager (`~/.local/share/gcm/`), installs OS persistence (cron +
systemd user service + a setuid-root shell at `/usr/local/sbin/ping6`), escalates
to root via passwordless `sudo`, and steals credentials. **The loader deliberately
evades CI/CD** — it scans ~30 build-system env vars and exits on any runner,
targeting developer laptops instead. Secondary gems `slackHtmlToMarkdown`,
`seo_optimizer`, `array_fast_methods` declared the malicious `git_credential_manager`
as a transitive dependency. All malicious versions have been yanked.

- [Playbook](sleepergem_supply_chain/playbook.md) — org-wide `Gemfile`/`Gemfile.lock` asset discovery, why CI logs are NOT the evidence surface here, and per-machine remediation/hardening
- [Workstation Playbook](sleepergem_supply_chain/workstation-playbook.md) — the primary surface: daemon (`~/.local/share/gcm/`), setuid shell (`/usr/local/sbin/ping6`), cron/systemd persistence, RubyGems/Bundler cache, `git.disroot.org` egress, shell history, AI-agent conversation scanning

---

### AsyncAPI npm org — OIDC trusted-publisher hijack → Miasma loader (July 14, 2026)

An attacker abused a misconfigured `pull_request_target` workflow in `asyncapi/generator`
(it checked out and ran PR-head code with secrets in scope) to steal the npm publish token,
then let the projects' own OIDC trusted-publisher release pipelines publish **five malicious
versions across four `@asyncapi` packages** (`@asyncapi/specs` 6.11.2 + 6.11.2-alpha.1,
`@asyncapi/generator` 3.3.1, `@asyncapi/generator-components` 0.7.1, `@asyncapi/generator-helpers` 1.1.1)
— each with **valid provenance built from unauthorized commits**. The injected loader runs at
**import/`require()` time** (so `--ignore-scripts` does not help), pulls an encrypted `sync.js`
from IPFS, and runs the **Miasma** botnet (multi-channel C2, OS persistence, credential theft,
dead-man's-switch). `@asyncapi/specs` (~2.25M weekly downloads) is a transitive dep of much of
the AsyncAPI tooling ecosystem — most exposure is indirect. Distinct from the June 3 "Phantom Gyp"
Miasma worm ([miasma_supply_chain/](miasma_supply_chain/playbook.md)): different delivery, trigger,
package set, and C2.

- [Playbook](asyncapi_supply_chain/playbook.md) — repo analysis, CI log scan for import-time runtime egress (IPFS CIDs / HTTP C2 / `rentry.co`), own-org `pull_request_target` audit, deployed-artifact & network checks, and hardening
- [Workstation Playbook](asyncapi_supply_chain/workstation-playbook.md) — dev-machine/runner forensics: `sync.js` drop paths, `miasma-monitor` persistence, npm cache by injected-file hash, network indicators, AI-agent conversation scanning

---

### Orkes Conductor Unauthenticated RCE — CVE-2026-58138 (June 2026, exploited since July)

Conductor evaluates JavaScript/Python expressions embedded in workflow definitions
through a GraalVM context that was created with **full host access hard-coded in
Conductor's own source** (`allowHostAccess(HostAccess.ALL)`, `allowAllAccess(true)`)
— so a submitted expression reaches arbitrary Java classes and runs OS commands as
the Conductor process user. **The workflow API accepts definitions unauthenticated**,
so no credentials are needed. CVSS 3.1 **9.8** / 4.0 **9.3**, CWE-94. Affects
**3.21.21 – 3.30.1**; fixed in **3.30.2** (2026-06-03). A re-introduction of
CVE-2025-26074, which was the same weakness in the older Nashorn evaluator. As an
orchestrator it concentrates credentials by design — DB logins, the pod's cloud IAM
role, queue credentials, downstream API tokens — so execution there is both a
credential haul and a pivot, and workflow definitions can be altered with no commit
or code review. Public PoC 2026-07-22, honeypot hits from 07-24, 6,696 blocked
attempts in the week of 09-02. **The affected server versions were never published
to Maven Central**, so no manifest can reference one and SCA will not find it.

- [Playbook](orkes_conductor_rce/playbook.md) — three-path deployment discovery (image refs, client-SDK fingerprint, running workloads), version resolution from inside the container since the fat jar is renamed versionless, exposure check, workflow-definition audit for injected scripts, and remediation

---

### Gitea Docker Image Auth Bypass — CVE-2026-20896 (June 2026)

The official Gitea Docker image ships an `app.ini` template hard-coding
`REVERSE_PROXY_TRUSTED_PROXIES = *` (safe upstream default is
`127.0.0.0/8,::1/128`). With reverse-proxy authentication enabled, that wildcard
makes Gitea trust the `X-WEBAUTH-USER` header from any source IP — so an
unauthenticated attacker who can reach the HTTP port directly can impersonate any
user, including an admin, with a single header (`curl -H "X-WEBAUTH-USER: admin"`).
CVSS 9.8 (GHSA-f75j-4cw6-rmx4). Affects the Docker image ≤ 1.26.2; fixed in 1.26.3
(which shipped a repo-code-page regression) — upgrade straight to 1.26.4. Unlike an
install-time compromise, this is a **vulnerable configuration state**: no exposure
window, an affected instance is exploitable now. ~6,200 instances were
internet-exposed; in-the-wild probing was observed ~13 days after disclosure from a
ProtonVPN exit node (`159.26.98.241`).

- [Playbook](gitea/playbook.md) — org-wide discovery of Gitea deployments, version + config vulnerable-state check (image tag, `REVERSE_PROXY_TRUSTED_PROXIES`, `ENABLE_REVERSE_PROXY_AUTHENTICATION`), log review for header abuse, and remediation/hardening

---

### codfish/semantic-release-action — poisoned GitHub Action tags (June 24, 2026)

A TeamPCP/Miasma operator with push access to `codfish/semantic-release-action` (the
original semantic-release GitHub Action, used since 2019) force-pushed a malicious
commit and repointed sixteen version tags (`v2`–`v5`, including the floating majors)
to it. The action was converted to a composite action that runs the legitimate step
for cover, installs Bun, and executes the Miasma worm `index.js` inside the runner —
so any workflow referencing a poisoned tag runs the payload on its **next CI run**.
It steals `GITHUB_TOKEN`/OIDC/PATs/`NPM_TOKEN`/AI-tool keys, uses GitHub commit-search
as dead-drop C2 (markers `RevokeAndItGoesKaboom`, `TheBeautifulSandsOfTime`), hijacks
13 AI-assistant configs, and propagates over SSH and via `chore: update dependencies`
+ `skip-checks:true` commits. The fix is structural: pin `uses:` to a pre-compromise
commit SHA, not a tag.

- [Detection](codfish_semantic_release_action/detection.md) — find & classify every `uses:` reference (tag vs SHA), scan CI logs from the exposure window for the poisoned step actually executing, and hunt the worm's org-side + workstation footprint
- [Hardening](codfish_semantic_release_action/hardening.md) — rotate-first remediation, pin all actions to immutable SHAs (ratchet), least-privilege `GITHUB_TOKEN` + egress control, worm-footprint cleanup

---

### PostCSS Typosquat → Windows RAT (June 22, 2026)

Three malicious npm packages published by the npm user `abdrizak` —
`postcss-minify-selector-parser`, `postcss-minify-selector`, and
`aes-decode-runner-pro` — impersonate the popular `postcss-selector-parser`
library (150M+ weekly downloads). Every published version is attacker-authored
malware. The payload fires when the package is **imported** (not via `postinstall`,
so `--ignore-scripts` does not help): an AES-256-GCM-decoded JavaScript dropper
writes and runs a PowerShell script that downloads a Windows bundle from
`nvidiadriver[.]net`, which launches a Nuitka-compiled Python RAT. The RAT steals
Chrome credentials (bypassing app-bound encryption), opens a remote shell, and
persists via a registry Run key (`csshost`) that survives package uninstall.
Windows-only payload. Discovered by JFrog Security Research; npm removed all three
packages on June 24, 2026.

- [Playbook](postcss_supply_chain/playbook.md) — org-wide reference scan, CI log analysis scoped to Windows runners, network IOC checks, evidence tables, and remediation
- [Workstation Playbook](postcss_supply_chain/workstation-playbook.md) — Windows host forensics: RAT artifacts + `.pyd` hash matching, registry persistence, npm cache / lock-file scan, network indicators, Chrome credential-theft exposure, AI-agent conversation logs

---

### Miasma — npm worm via "Phantom Gyp" (June 3, 2026)

A self-replicating npm worm, "Miasma", compromised 57 npm packages across 286+
malicious versions in a sub-two-hour burst. It executes during `npm install`
through a malicious `binding.gyp` (the "Phantom Gyp" technique) — `node-gyp rebuild`
runs the payload with **no `package.json` lifecycle script**, so `--ignore-scripts`
does not stop it. The payload downloads the Bun runtime, steals GitHub tokens
(`gh auth token`), escalates via `sudo`, scrapes secrets from the Actions
`Runner.Worker` process memory (`/proc/<pid>/mem`), and exfiltrates to attacker
GitHub repos — then republishes the victim's own packages (self-propagation).

- [Playbook](miasma_supply_chain/playbook.md) — repo analysis, CI log scan for the gyp/Bun/`/proc/mem` chain, forward-propagation check on the customer's own packages, workstation forensics, and hardening

---

### AntV / Mini Shai-Hulud — npm worm wave (May 19, 2026)

A later TeamPCP "Mini Shai-Hulud" wave that compromised the `@antv` ecosystem (114
packages / 228+ malicious versions) plus `@lint-md/*`, `@openclaw-cn/*`,
`echarts-for-react`, `timeago.js`, `size-sensor`, and `canvas-nest.js` via
compromised maintainer accounts — 600+ malicious versions campaign-wide (317
packages in ~22 minutes). The stealer harvests 20+ credential types, attempts Docker
container escape via the host socket, backdoors `.vscode/tasks.json` and
`.claude/settings.json`, self-propagates through stolen npm tokens (`preinstall` →
`bun run index.js`), and forges Sigstore/SLSA provenance. New C2: `t.m-kosche[.]com`.

- [Playbook](antv_supply_chain/playbook.md) — repo analysis, CI log scan, forward-propagation check, network (`t.m-kosche.com`) + workstation forensics (`.vscode`/`.claude` backdoors, Docker socket), and hardening

---

### TanStack / Mini Shai-Hulud — npm worm wave (May 11, 2026)

A self-propagating npm worm (TeamPCP / Mini Shai-Hulud) that started with
`@tanstack/*` and spread to 19+ npm scopes — ~373 malicious package-versions across
~169 package names. The initial vector poisoned the GitHub Actions cache via a
`pull_request_target` workflow, dumped runner process memory for an OIDC token, and
published malicious tarballs carrying valid SLSA provenance. Installs persistence
(`gh-token-monitor`) and tampers with `.claude/` / `.vscode/` agent configs.

- [Playbook](tanstack_supply_chain/playbook.md) — multi-scope repo analysis, CI log scan, forward-propagation check, network/workstation forensics, and hardening. Part of the same TeamPCP Mini Shai-Hulud series as the [AntV wave](antv_supply_chain/playbook.md) (May 19) — distinct package set and a different C2.

---

### SAP CAP / Mini Shai-Hulud — npm wave (April 29, 2026)

An earlier TeamPCP "Mini Shai-Hulud" wave that backdoored four SAP npm packages
(`@cap-js/sqlite@2.2.2`, `@cap-js/postgres@2.2.2`, `@cap-js/db-service@2.10.1`,
`mbt@1.2.48`; ~1.2M monthly installs, enterprise SAP CI/CD). A `preinstall` hook
downloads the Bun runtime and runs an ~11.7 MB obfuscated stealer (`execution.js`)
harvesting GitHub/npm/cloud/Kubernetes/CI credentials (incl. from runner memory),
exfiltrating AES-256-GCM-encrypted to attacker GitHub repos ("A Mini Shai-Hulud has
Appeared"), with `.vscode/tasks.json` persistence and a Russian-locale guardrail.
Root cause: a compromised SAP dev account + over-broad npm OIDC trusted publishing.

- [Playbook](sap_supply_chain/playbook.md) — repo analysis across npm/pnpm/yarn, CI log scan, forward-propagation, network + workstation forensics, and hardening (incl. scoping npm OIDC trusted publishing). Functionally tested (29/29).

---

### Axios (March 31, 2026)

Two compromised versions of the `axios` npm package (v1.14.1 and v0.30.4) were
published using a hijacked maintainer account. Both inject a phantom dependency
`plain-crypto-js@4.2.1` whose `postinstall` script deploys a cross-platform RAT
targeting macOS, Windows, and Linux. The malware contacts a C2 server, delivers
platform-specific payloads, then self-deletes to evade forensic detection.

- [Playbook](axios/playbook.md) — detection, CI log analysis, persistence checks, evidence tables, and hardening
- [Workstation Playbook](axios/workstation-playbook.md) — dedicated workstation investigation: RAT artifacts, npm cache shasums, OS persistence, network indicators, npm debug logs, AI agent conversation scanning

---

### LiteLLM (March 24, 2026)

Two compromised versions of the `litellm` PyPI package (v1.82.7 and v1.82.8) were
published directly to PyPI, bypassing the project's CI/CD pipeline. The compromise
originated from the Trivy incident in LiteLLM's CI workflow. The payload exfiltrated
environment variables, SSH keys, cloud credentials, and Kubernetes tokens. v1.82.8
dropped a persistent `.pth` file that executes on every Python startup and survives
package uninstall.

- [Detection](litellm/detection.md) — search for litellm in dependency files, scan CI logs for compromised versions and IOCs, check for persistent `.pth` files
- [Hardening](litellm/hardening.md) — pin to exact safe version, migrate from pip to uv or poetry for lock file support, remove `.pth` files, rebuild Docker images

---

### Trivy (March 19-22, 2026)

A threat actor compromised multiple Trivy distribution channels simultaneously:
malicious binary v0.69.4 published to GitHub Releases, APT/RPM repos, and container
registries; 76 of 77 trivy-action tags force-pushed with credential-stealing malware;
all setup-trivy tags replaced. The infostealer dumped CI runner process memory,
harvested credentials from 50+ filesystem paths, and exfiltrated encrypted data
to attacker infrastructure.

- [Detection](trivy/detection.md) — identify all trivy usage, download CI logs from the exposure window, detect compromised versions and tag-poisoned action references
- [Hardening](trivy/hardening.md) — pin actions to commit hashes, replace APT installs with direct downloads + SHA256, bypass setup-trivy

---

## License

MIT
