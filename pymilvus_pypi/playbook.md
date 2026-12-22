# pymilvus 3.0.6 Release-Pipeline Compromise (PyPI, December 22 2026) — Investigation Playbook

> **Dry-run 2026-12-22:** Phase 1 against `milvus-io` and `zilliztech` (true positives) and `expressjs` (clean), in bash and zsh. Phase 2 against the 56 `milvus-io/pymilvus` runs in the window: it found the runs that built, tested and published 3.1.0rc122 and 3.0.6, and did not match `3.0.6rc4`, `3.1.0rc121` or `3.1.0rc123`. The version pattern was also run on sample pip, uv and poetry lines. Phases 3 and 4 (macOS, local Docker) against planted placeholder files and images: every planted copy found, clean ones ignored. The pip-cache check was only tested for its method, with a clean 3.0.5 wheel. Not exercised: the Windows and Kubernetes commands, and a real 3.0.6 install.

> **CI/CD platform note:** This playbook targets GitHub Actions. For other platforms, adapt the log-collection commands. The logic is the same: find every way the org consumes `pymilvus`, collect run logs from the exposure window, search for the two malicious versions, then check hosts and images.

> **⚠️ As released, the payload does not send any data.** A bug crashes it before the network call, on every machine. Several research teams confirmed this and no data theft has been reported. The release is still malicious: find it, remove it, and rotate credentials as a precaution. **A clean egress log is expected even on an affected host, so it does not clear anyone.**

> **⚠️ Trigger model: import, not install.** There is no install hook. The code runs each time a Python process executes `import pymilvus` (application start, tests, notebooks). An install log proves **exposure**; it does not prove the code ran.

> **⚠️ Do not import the package to check its version.** `python -c "import pymilvus; print(pymilvus.__version__)"` runs the payload. `pip show pymilvus` is safe because it only reads metadata.

---

## Incident Details

### Advisory

- **GHSA:** [GHSA-3qrm-jmpj-x547](https://github.com/advisories/GHSA-3qrm-jmpj-x547) — malware, `pymilvus` `= 3.0.6`, no patched version. OpenSSF entry `MAL-2026-22228`.
- **Original report and maintainer replies:** [milvus-io/pymilvus#4037](https://github.com/milvus-io/pymilvus/issues/4037).
- **How it was published:** the attacker used `sre-ci-robot`, the project's merge bot, to push commit `89eb3cd1` straight to `master` and then to create the GitHub release `v3.0.6`. The project's own workflow built that release and uploaded it to PyPI through Trusted Publishing. No PyPI token was needed. How the attacker got access to the bot account is not known.
- **Status (22 Dec):** both versions were removed, the `v3.0.6` tag and release were deleted, `master` was restored, the bot's credentials were rotated, and PyPI releases now need a maintainer's approval.

### Affected artifacts

| Artifact | Malicious | Clean |
|---|---|---|
| PyPI `pymilvus` | `3.0.6` (wheel and sdist) | `3.0.5` and earlier |
| TestPyPI `pymilvus` | `3.1.0rc122` (wheel and sdist) | `3.0.6rc1`–`rc4` and `3.1.0rc117`–`rc121` don't contain the payload |
| git `milvus-io/pymilvus` | commit `89eb3cd1`; `master` from 07:06 to 07:25 UTC; tag `v3.0.6` until it was deleted | `master` after the maintainers reset it |

`pymilvus/__init__.py` is the same file in both malicious versions.

### Exposure window

```bash
# All times 22 Dec 2026, UTC
#   07:06:37  payload pushed to master              (reverted 07:25:43)
#   07:07:14  3.1.0rc122 uploaded to TestPyPI       (removal confirmed 08:02)
#   07:24:24  3.0.6 uploaded to PyPI                (removed some time between 07:50 and 07:59)
#   ~07:46    TUNA and Tencent Cloud public mirrors were listing 3.0.6 (both clean when re-checked later that day)
# Padded window for CI runs. It starts 6 hours early because a GitHub-hosted job can run that long,
# so a run created before the release can still have installed it.
export SINCE='2026-12-22T01:00:00Z'
export UNTIL='2026-12-22T09:00:00Z'
# If you install through an internal mirror or cache (Artifactory, Nexus, devpi), there is NO end date
# until 3.0.6 is purged from it. Set UNTIL to today.
```

### Indicators of compromise

```bash
# The two malicious versions, as written by pip, uv, poetry, file names and metadata,
# including upgrades ("3.0.5 -> 3.0.6") and pip's "already satisfied ... (3.0.6)".
# Does not match 3.0.5, 3.0.60, 3.0.6rc4, 3.1.0rc121 or pymilvus-model.
export BAD_RE='pymilvus([-=_ (]+| v|(\[[^ ]*|[<>=!~][^ ]*)? in .*\(| \(?v?[0-9][0-9.a-z]* -> v?)(3\.0\.6|3\.1\.0rc122)(\.tar\.gz|\.dist-info|$|[^.0-9a-z])'
export BAD_IP='131.162.125.176'                # hard-coded destination: http://131.162.125.176:8080/collect
export BAD_COMMIT='89eb3cd11a3f'               # full: 89eb3cd11a3fa2ce9c0319c8b5fe64204f0e86be

# Text in the malicious pymilvus/__init__.py:  "Supply chain injection: pymilvus package"
# SHA-256
export BAD_SHA='4a15afd2e627763b22d9ccba980d8a48a32ed7169dad4df7148dab0f1e5b8bef|cb09b05151f251c0daa552122b8e9a61922ff305102dc9ffdd46d9973daaed8d|c85afda291f2f942f4d6972b7085cfd04837abcb6c377c01f8c2f8b5096d98ab|cb2b3a5202adb4697b5ec2b85310af81c3b7a9b9d92d815ec238005eefe99fc3|cf5bc9b43dd522ab3daa7034a44003d08ca86b3e5ac217dbd1afbe562c30f607'
#   4a15afd2…  pymilvus/__init__.py (both versions)
#   cb09b051…  pymilvus-3.0.6-py3-none-any.whl
#   c85afda2…  pymilvus-3.0.6.tar.gz
#   cb2b3a52…  pymilvus-3.1.0rc122-py3-none-any.whl
#   cf5bc9b4…  pymilvus-3.1.0rc122.tar.gz
```

No second stage, persistence or self-propagation was found, so there are no dropped files to look for.

### What IS affected

- Any environment that resolved `pymilvus` from PyPI between 07:24 and 07:59 UTC with a specifier that allows 3.0.6 (`pymilvus`, `>=2.5`, `~=3.0`, `>=3,<4`) and no lock file.
- **Indirect installs.** `langchain-milvus` 0.4.0 (`pymilvus>=3.0.0,<4.0`) and `milvus-haystack` 0.1.0 (`pymilvus>=3.0.2`) both allow 3.0.6.
- Container images built in the window, CI dependency caches saved in the window, and internal mirrors that stored the files.
- Installs from git that followed `master` between 07:06 and 07:25 UTC.
- Jobs that install pre-releases from TestPyPI (`3.1.0rc122`).

### What is NOT affected

- `pymilvus` 3.0.5 and earlier. The original report checked every file of 2.6.15–2.6.19 and 3.0.1–3.0.5.
- Specifiers that exclude 3.x, for example `llama-index-vector-stores-milvus` 1.3.0 (`pymilvus>=2.6.7,<3`).
- conda-forge installs: the channel went no further than 3.0.5.
- `pymilvus-model`, `milvus-lite` and `milvus-cli`: separate packages, with no PyPI release that day.
- An environment that installed 3.0.6 but never imported it is exposed, but the code did not run there.

Not checked by anyone we know of: official or third-party Docker images that bundle `pymilvus`. Use Phase 4 on the ones you run.

### Lock file protection

- A committed `uv.lock`, `poetry.lock` or `Pipfile.lock` with 3.0.5 or earlier protects you **if** CI installs from it (`uv sync --frozen`, `poetry install`, `pipenv sync`). `pip install -r requirements.txt` with a range does not.
- **A `uv.lock` that already recorded 3.0.6 is still dangerous.** It stores full file URLs, and the original report found that the 3.0.6 files could still be downloaded from their direct URLs after the release was removed.
- `poetry.lock` and `Pipfile.lock` go through the index, so a lock on 3.0.6 now fails to install.

---

## Setup

```bash
export ORG="your-org-name"
export OUT="/tmp/supply-chain-scan-pymilvus"; mkdir -p "$OUT/logs"
```

Reuse `$OUT` if it already holds logs from an earlier run, and write findings to files there instead of keeping them in the conversation.

---

## Phase 1: Repo Analysis

**Goal:** find every repo that consumes `pymilvus`, directly or through another package, and decide whether it could have resolved a malicious version.

```bash
# Code search allows about 10 queries a minute: pace it, retry, and report what still failed.
# Takes about 2 minutes.
s() { for try in 1 2 3; do sleep 7
    out=$(gh search code "$1" --owner "$ORG" "${@:2}" --json repository,path -L 200 2>&1) \
      && { echo "$out" | python3 -c "import json,sys; [print(i['repository']['nameWithOwner'], i['path'], sep='\t') for i in json.load(sys.stdin)]"; return; }
    sleep 60; done
  echo "FAILED, run it again by hand: $*: $out" | head -c 300 >&2; echo >&2; }
{
  for f in requirements.txt pyproject.toml uv.lock poetry.lock Pipfile Pipfile.lock setup.py environment.yml Dockerfile; do s "pymilvus" --filename "$f"; done
  s "pymilvus path:.github/workflows"
  for p in langchain-milvus milvus-haystack; do s "$p" --extension toml; s "$p" --extension txt; done
} | sort -u > "$OUT/refs.tsv"; wc -l "$OUT/refs.tsv"
```

> **Positive control:** before trusting an empty result, confirm that `gh search code "requests" --owner "$ORG" --filename requirements.txt` returns hits. A broken search and a clean org look the same.

```bash
# Print what each file declares, and what each lock file resolved to
cat > "$OUT/versions.py" <<'EOF'
import re, sys
t = sys.stdin.read()
for m in re.finditer(r'name = "pymilvus"\r?\nversion = "([^"]+)"', t): print("locked", m[1])              # uv.lock, poetry.lock
for m in re.finditer(r'"pymilvus": \{[^}]*?"version": "([^"]+)"', t, re.S): print("locked", m[1])         # Pipfile.lock
for m in re.finditer(r'(?im)^.*(?<![\w.-])(?:pymilvus|langchain-milvus|milvus-haystack)(?![\w-]).*$', t): print("line", m[0].strip()[:200])
EOF
# Don't name the variable "path": in zsh that overwrites $PATH
while IFS=$'\t' read -r repo file; do
  body=$(gh api "repos/$repo/contents/$file" -H 'Accept: application/vnd.github.raw' 2>/dev/null </dev/null) \
    || { echo "$repo/$file: COULD NOT READ, check by hand"; continue; }
  printf '%s\n' "$body" | python3 "$OUT/versions.py" | sort -u | sed "s|^|$repo/$file: |"
done < "$OUT/refs.tsv" > "$OUT/versions.txt"

grep 'COULD NOT READ' "$OUT/versions.txt"
grep -E '[^0-9.](3\.0\.6|3\.1\.0rc122)($|[^.0-9a-z])' "$OUT/versions.txt"      # pinned or locked to a malicious version
# Pull requests touched since the release that mention pymilvus: look for bumps to a malicious version
gh search prs --owner "$ORG" pymilvus --updated ">=2026-12-22" --json repository,number,title,state -L 200 \
  --jq '.[] | "\(.repository.nameWithOwner)#\(.number) \(.state) \(.title)"'
```

**Classify each repo:**

| Finding | Meaning |
|---|---|
| Locked or pinned to `3.0.5` or earlier, and CI installs from the lock | Not affected |
| Range that excludes 3.x (`<3`) | Not affected |
| Locked or pinned to `3.0.6` or `3.1.0rc122` | **Affected.** Fix the lock file now, then find which runs used it |
| Unpinned or a range that allows 3.0.6, no lock file, or CI ignores the lock | **Could be affected.** Phase 2 decides |
| Only `langchain-milvus` or `milvus-haystack` | Same rules: check the resolved `pymilvus` version |

---

## Phase 2: CI Run Analysis

**Goal:** find the runs that installed a malicious version. `pymilvus` can arrive indirectly, so scan every repo with runs in the window, not only the ones from Phase 1.

```bash
# 1. Runs in the window. Skipped runs and runs that were never approved did not execute, so leave them out
gh repo list "$ORG" -L 4000 --no-archived --json nameWithOwner --jq '.[].nameWithOwner' > "$OUT/repos.txt"
: > "$OUT/repos-failed.txt"; : > "$OUT/logs-missing.txt"
xargs -P 8 -n 1 sh -c 'gh run list -R "$0" --created "$SINCE..$UNTIL" -L 1000 --json databaseId,conclusion --jq ".[] | select(.conclusion != \"skipped\" and .conclusion != \"action_required\") | \"$0 \(.databaseId)\"" 2>/dev/null || echo "$0" >> "$OUT/repos-failed.txt"' \
  < "$OUT/repos.txt" > "$OUT/runs.txt"

# 2. Download logs through the API ("gh run view --log" can return nothing without an error).
#    A run with 0 jobs never started. Any other run without a log is recorded as a gap
xargs -P 8 -n 2 sh -c 'f="$OUT/logs/$(echo "$0" | tr / _)-$1"
  gh api "repos/$0/actions/runs/$1/logs" > "$f.zip" 2>/dev/null && unzip -p "$f.zip" > "$f.log" 2>/dev/null; rm -f "$f.zip"
  [ -s "$f.log" ] && exit 0; rm -f "$f.log"
  [ "$(gh api "repos/$0/actions/runs/$1/jobs" --jq .total_count 2>/dev/null)" = 0 ] || echo "$0 $1" >> "$OUT/logs-missing.txt"' \
  < "$OUT/runs.txt"
wc -l "$OUT/runs.txt" "$OUT/repos-failed.txt" "$OUT/logs-missing.txt"; ls "$OUT/logs" | wc -l

# 3. Remove colour codes first: uv puts them between the package name and the version, which hides matches
find "$OUT/logs" -name '*.log' -exec perl -i -pe 's/\e\[[0-9;]*[mK]//g' {} +

# 4. Search
grep -rniE "$BAD_RE" "$OUT/logs" | tee "$OUT/ci-hits.txt"                       # malicious versions
grep -rnE "milvus-io/pymilvus.*(@|commit )|$BAD_COMMIT" "$OUT/logs"             # installs from git
grep -rnF "$BAD_IP" "$OUT/logs"                                                  # rare: the payload prints nothing, but a linter may print the source
grep -rniE '(Collecting|Downloading|Successfully installed|Installing|\+) .*pymilvus' "$OUT/logs" | wc -l   # control: clean installs should appear here
```

`repos-failed.txt` and `logs-missing.txt` are gaps in coverage, not clean results. Retry them, and list what is still missing in the report. Only the last attempt of a re-run job is downloaded.

**Classify each hit:**

- `Successfully installed … pymilvus-3.0.6`, `+ pymilvus==3.0.6` (uv), `Installing pymilvus (3.0.6)` (poetry) → **installed**. If a later step ran the application, its tests or a notebook, treat it as **imported**.
- `Collecting pymilvus==3.0.6` followed by `No matching distribution found` → a pin on the removed release. Nothing was installed in that run. Fix the pin and check earlier runs.
- **No version in the log** (`pip install -q`, or an install hidden inside `docker build`) on a repo that could be affected, with the install step running between 07:24 and 07:59 UTC → unknown. Treat it as installed.

```bash
# Dependency caches saved on the day can bring 3.0.6 back in later runs
cut -d' ' -f1 "$OUT/runs.txt" | sort -u | while read -r repo; do
  gh cache list -R "$repo" -L 100 --json id,key,createdAt \
    --jq ".[] | select(.createdAt >= \"2026-12-22T07:00\" and .createdAt < \"2026-12-23\") | \"$repo \(.id) \(.createdAt) \(.key)\"" 2>/dev/null </dev/null
done | grep -iE 'pip|uv|poetry|python|venv|conda' | tee "$OUT/ci-caches.txt"
# Delete one with: gh cache delete <id> -R <repo>
```

---

## Phase 3: Hosts and Developer Machines

Read files only. Do not start Python with `pymilvus` in an affected environment.

```bash
# macOS and Linux. Set ROOT to a narrower path to go faster
ROOT="${ROOT:-/}"
# 1. Installed copies, including virtualenvs and the uv cache
find "$ROOT" \( -path /proc -o -path /sys -o -path /System/Volumes \) -prune -o \
  -type d \( -name 'pymilvus-3.0.6.dist-info' -o -name 'pymilvus-3.1.0rc122.dist-info' \) -print 2>/dev/null
# 2. The payload itself, whatever the metadata says (git installs, vendored copies)
find "$ROOT" \( -path /proc -o -path /sys -o -path /System/Volumes \) -prune -o \
  -type f -path '*/pymilvus/__init__.py' -exec grep -lF "$BAD_IP" {} + 2>/dev/null
# 3. pip's download cache. File names there are hashes, so compare the content
find "$(pip3 cache dir)" -type f -name '*.body' -exec shasum -a 256 {} + 2>/dev/null | grep -E "$BAD_SHA"
```

An `http/` folder in pip's cache comes from an older pip, and check 3 can't read it. If you are unsure, run `pip cache purge`.

```powershell
# Windows
Get-ChildItem "$env:USERPROFILE","$env:LOCALAPPDATA" -Recurse -Directory -Include "pymilvus-3.0.6.dist-info","pymilvus-3.1.0rc122.dist-info" -ErrorAction SilentlyContinue
```

**Was it imported?** Look for `pymilvus/__pycache__/__init__.cpython-*.pyc` next to a malicious copy. In an environment created by **uv**, that file normally appears only after an import. **pip** creates it at install time, so there it proves nothing. If you can't tell, assume it was imported.

**AI-agent logs and shell history:** an assistant may have installed it for the user. Search `~/.claude/projects/**/*.jsonl`, `~/.codex/`, Cursor logs and shell history for `pymilvus` installs on 22 December. **Exclude the current investigation session**, which always matches the strings it just read.

**Internal mirrors:** search Artifactory, Nexus, devpi or your pull-through cache for `pymilvus-3.0.6*` and `pymilvus-3.1.0rc122*`, and for the hashes in `$BAD_SHA`. Download logs there show which machines fetched the files.

---

## Phase 4: Container Images

```bash
# List the files in every local image created since the release, without starting it
docker images -q --no-trunc | sort -u | while read -r id; do
  created=$(docker inspect -f '{{.Created}}' "$id")
  # Reproducible builds use a fixed old date (1970, 1980): check those too
  case "$created" in 19*|0001*) ;; *) [[ "$created" > "2026-12-22T07:00" ]] || continue ;; esac
  cid=$(docker create "$id" none 2>/dev/null) || { echo "$id: could not be checked"; continue; }
  docker export "$cid" | tar -tf - | grep -E 'pymilvus-(3\.0\.6|3\.1\.0rc122)\.dist-info/METADATA$' | sed "s|^|$id: |"
  docker rm "$cid" >/dev/null
done

# Images running in Kubernetes: compare with your build history for 22 December, then pull and check them as above
kubectl get pods -A -o jsonpath='{range .items[*]}{range .status.containerStatuses[*]}{.image}{"\t"}{.imageID}{"\n"}{end}{end}' | sort -u
```

If you generate SBOMs for your images, searching those for `pymilvus` 3.0.6 is faster. An image that contains 3.0.6 and runs an application that uses Milvus has imported it.

---

## Phase 5: Network and Impact

**1. Network.** Search egress, proxy and flow logs from 2026-12-22 07:02 UTC onwards for `131.162.125.176`, port 8080.

- **No hits:** expected. It does not clear a host that has the package.
- **Any hit:** not the known payload, which never connects. Treat the host as compromised: isolate it, keep evidence, and rotate everything it could reach immediately.

**2. What the code tried to read.** Use this list to scope the precautionary rotation:

| Type | Read by the payload |
|---|---|
| Environment | Every variable of the importing process, and of process 1 (`/proc/1/environ`), usually the main process in a container |
| Cloud and infrastructure | `~/.aws/`, `~/.aws-saml`, `~/.aws-vault/`, `~/.config/aws-vault/`, `~/.azure/`, `~/.kube/`, `~/.vault-token`, `/etc/config` |
| Git | `~/.git-credentials`, `~/.gitconfig`, `~/.config/git-credential-manager/`, `~/.gitlab-token`, `~/.gitlab-cli/config.yml` |
| AI tools | `~/.claude/`, `~/.claude.json`, `~/.config/Claude/`, `~/.codex/`, `~/.config/codex/`, `~/.openai/`, `~/.config/openai/`, `~/.gemini/oauth_creds.json`, OpenCode and OpenClaw configuration |
| Shell | `~/.bashrc`, `~/.bash_profile`, `~/.profile`, `~/.zshrc`, `~/.zshenv`, `~/.bash_history`, `~/.zsh_history` |

It does **not** read `~/.ssh`, browser data or crypto wallets.

**3. Secrets of an affected CI run:**

```bash
repo="owner/name"; run="123456789"      # one confirmed run from Phase 2
read -r wf sha < <(gh api "repos/$repo/actions/runs/$run" --jq '"\(.path | split("@")[0]) \(.head_sha)"')
gh api "repos/$repo/contents/$wf?ref=$sha" -H 'Accept: application/vnd.github.raw' \
  | grep -oE 'secrets\.[A-Za-z0-9_]+|secrets: *inherit|id-token: *write|environment: *.*' | sort -u
```

---

## Phase 6: Remediation, in order

1. **Stop it from coming back.** Pin `pymilvus==3.0.5`, or exclude the release with `pymilvus!=3.0.6`. Regenerate any lock file that recorded 3.0.6 or 3.1.0rc122.
2. **Purge copies.** Internal mirrors first, then the CI caches from `$OUT/ci-caches.txt`, then local caches: `uv cache clean pymilvus` and `pip cache purge` (pip can't remove a single download).
3. **Rebuild, don't patch.** Recreate affected virtualenvs. Rebuild affected images with `docker build --no-cache` and redeploy, because an upgrade in a later layer leaves the old files in the image.
4. **Rotate as a precaution** wherever 3.0.6 was imported, or may have been. Start with production secrets in the environment of the importing process, then cloud, Vault and Git credentials, then AI-provider keys. If Phase 5 found network traffic, do this first and treat it as an incident.
5. **Block** `131.162.125.176` at egress and alert on it.
6. **Reduce the next exposure.** Install from lock files in CI, and hold back very new releases (for example uv's `exclude-newer`). This release was removed within about 35 minutes.
7. **If you publish packages from GitHub Actions:** require a reviewer on the publishing environment, and don't let bot accounts push to the default branch or create releases on their own. Those two gaps made this attack possible.

---

## Pitfalls & Fixes

- **Checking the version by importing it runs the payload.** Use `pip show` or read `dist-info`.
- **"Nothing in the egress logs" is not a clean result.** The known payload crashes before it connects. Decide on the package version, not on traffic.
- **`gh run view --log` can return an empty log and still report success** (seen with gh 2.54.0). Every search then looks clean. Phase 2 uses the API and records runs without a log.
- **`3.0.6rc1`–`3.0.6rc4` are not this release.** They are earlier development builds on TestPyPI without the payload. A plain search for `3.0.6` matches them; `$BAD_RE` doesn't.
- **uv's coloured output hides the version.** Remove colour codes before searching (Phase 2, step 3).
- **A quiet install is not a clean install.** `pip install -q` and many Docker builds never print versions.
- **The GitHub advisory mentions SSH tokens.** The malicious file has no path under `~/.ssh`. Secrets of any kind held in environment variables are in scope.
- **Source-code matches are not exposure.** `import pymilvus` in a repo says it uses the package, not which version it resolved.
- **There is no clean 3.0.6.** PyPI doesn't allow a file name to be reused, so the next clean release needs a different version number.

---

## Evidence table

Write one row per finding: repos to `$OUT/evidence-repos.csv`, CI runs to `$OUT/evidence-ci-runs.csv`, and hosts, images and mirrors to `$OUT/evidence-hosts.csv`:

| Source | Location | How `pymilvus` is declared | Resolved version | Installed in window? | Imported? (yes / no / unknown) | Egress to `131.162.125.176` | Verdict |
|---|---|---|---|---|---|---|---|
| repo / CI run / host / image / mirror | | | | | | | Not affected / Exposed / Payload ran / Compromised |

- **Exposed:** 3.0.6 or 3.1.0rc122 was installed or stored, but not imported.
- **Payload ran:** it was imported, or you can't rule that out. The known payload sent nothing. Rotate as a precaution.
- **Compromised:** there was traffic to the IP address.

If nothing was found, record that together with the output of the positive controls.

## References

- Original report and maintainer replies: https://github.com/milvus-io/pymilvus/issues/4037
- GHSA-3qrm-jmpj-x547: https://github.com/advisories/GHSA-3qrm-jmpj-x547
- OpenSSF malicious-packages MAL-2026-22228: https://github.com/ossf/malicious-packages/blob/1924ae5b23367b5fb016a5d00c3d040f5868ec06/osv/malicious/pypi/pymilvus/MAL-2026-22228.json
- StepSecurity: https://www.stepsecurity.io/blog/pymilvus-compromised-pypi-3-0-6-credential-stealer
- SafeDep: https://safedep.io/blog/pymilvus-pypi-compromise
- JFrog: https://research.jfrog.com/post/pymilvus-pypi-compromise/
- Socket: https://socket.dev/blog/pymilvus-compromise
