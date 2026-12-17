# Redis CI Compromise and the Revoked packages.redis.io Signing Key (December 2026) — Investigation Playbook

> **What this playbook is for.** On 14 Dec 2026 an attacker used compromised GitHub tokens belonging to two Redis engineers to push secret-dumping GitHub Actions workflows to public and internal Redis repositories. Two of the payloads reached the `Build` environment of `redis/memtier_benchmark`, which held the private key that signed the **packages.redis.io** APT repository. Redis's install docs now say that key **"has been compromised and is revoked"**. On 16 Dec at 18:00 UTC Redis moved to separate new APT and RPM keys and re-signed every package on packages.redis.io. Redis reports **no confirmed tampering** of Redis packages or container images so far, and its release review continues.
>
> The customer-side questions this playbook answers:
> 1. **Where do we still trust the old key?** Dockerfiles, base images, CI jobs and provisioning scripts that fetch `https://packages.redis.io/gpg`, and images that already contain it. Since 16 Dec these builds fail (`NO_PUBKEY 1DAFBC586C45B649`), and anything that still trusts the old key would accept packages signed by whoever holds it.
> 2. **What did we install or build from Redis between 13 and 16 Dec**, while the compromised key was still the trusted one?
> 3. **Do we use the Redis Cloud Terraform provider 2.21.0**, released during the attack and still pending Redis's verification?
> 4. **Are we one of the 26 Redis Cloud databases** whose backups were taken?

> **Trigger model: install/build time.** The risk lives where `apt-get` / `dnf` installs Redis from packages.redis.io: Dockerfiles, CI jobs, cloud-init, Ansible/Chef/Puppet, devcontainers. Application code that talks to Redis is not involved. Redis says none of its official client libraries were affected.

> **Note for AI agents:** commands target GitHub (code search, Actions logs) and Docker. Adapt the search and log-download steps to other SCM/CI platforms; the patterns stay the same.

> **Dry-run 2026-12-17:** Phase 1 against the `ToolJet` org: 6 files (production Dockerfiles and an EC2 setup script) correctly tagged `OLD_KEY_URL`. Phase 1b's lock-file parser against a sample `.terraform.lock.hcl`. Phase 2 against three local test images: one with the old key in `/usr/share/keyrings` (flagged), one without (clean) and one that doesn't exist (reported, not silently skipped). Not exercised: Phase 3 against a live org (its patterns come from the error strings Redis documents) and the RPM `rpm -q` check.

---

## Variables — Fill These In First

```bash
export ORG="your-github-org"
export OUT="/tmp/supply-chain-scan-redis"; mkdir -p "$OUT/logs"

export SINCE="2026-12-13T00:00:00Z"      # Redis: initial access on 13 Dec
export RESIGNED="2026-12-16T18:00:00Z"   # Redis: new keys + re-signed packages

export OLD_KEY_FPR="54318FA4052D1E61A6B6F7BB5F4349D6BF53AA0C"   # compromised, revoked
export OLD_KEY_ID="5F4349D6BF53AA0C"                            # rpm name: gpg-pubkey-bf53aa0c
export NEW_APT_FPR="7D18B3118601AE8E7164060C1DAFBC586C45B649"   # https://packages.redis.io/keys/deb
export NEW_RPM_FPR="5DAA5A7FCE7450B903D32E3729433865E9392AB4"   # https://packages.redis.io/keys/rpm
```

---

## Incident Details

Sources: **R** = Redis incident post, **D** = Redis APT/RPM install docs, **S** = StepSecurity, **V** = checked directly on 17 Dec 2026.

| Date (UTC) | Event |
|---|---|
| 8 Dec | Last legitimate signing run: the `memtier_benchmark` 2.6.2 release job imported the APT signing key in its `Build` environment (no branch rule, no required reviewers) (S) |
| 13 Dec | Attacker gains access to a service Redis uses to manage software test results, then uses a compromised access key to read stored credentials (R) |
| 14 Dec 18:45–19:00 | 27 commits (1 probe + 26 secret-dumping workflows) pushed to 9 public repos on branch `i27620-secret-audit-20261215`, then the branch is deleted (S). Redis: workflows also ran in internal repos and "exposed a limited number of credentials" (R) |
| 14 Dec 18:56 | Redis Cloud Terraform provider **v2.21.0** published; its tag push came from the second engineer account (S, V). Redis: the malicious workflow was not pushed to the provider repo; verification of 2.21.0 is **pending** (R) |
| 14 Dec | Redis revokes the GitHub tokens (R) |
| 15 Dec | GitHub Actions disabled across 208 repos; Docker Hub activity for `redis` and `redislabs` reviewed through 04:55 UTC with no confirmed attacker activity (R) |
| 16 Dec 16:14 | Redis incident post: 8.4 MB of backup data taken from 26 entry-level databases; three GitHub App release keys (RedisJSON, RedisTimeSeries, RedisBloom) replaced (R) |
| 16 Dec 18:00 | Old signing key replaced by separate APT and RPM keys; all packages on packages.redis.io re-signed; signing moved to AWS KMS (R, D) |
| 17 Dec | Official `redis` Docker Hub tags last updated 11 Dec, before the attack (V). The old key on keyserver.ubuntu.com carries **no revocation signature** (V): systems keep trusting it until you remove it |

### What IS affected (potentially)

- **Anything that trusts the old key** `54318FA4052D1E61A6B6F7BB5F4349D6BF53AA0C`: hosts and container images with it in `/usr/share/keyrings/`, `/etc/apt/keyrings/`, `/etc/apt/trusted.gpg(.d)` or the rpm database (`gpg-pubkey-bf53aa0c`), and every Dockerfile or script that fetches `https://packages.redis.io/gpg`.
- **Redis packages installed or images built from packages.redis.io between 13 Dec and 16 Dec 18:00 UTC**, while the old key was still the trusted one. Redis has found no tampering, but its release review is not finished.
- **Redis Cloud Terraform provider 2.21.0** (`registry.terraform.io/redislabs/rediscloud`), pending Redis's verification.
- **Redis Cloud:** 26 entry-level databases purchased through third-party services. Redis has contacted the owners directly.

### What is NOT affected (per Redis)

- **Official Redis client libraries:** "None of the official Redis client libraries were affected."
- **Official `redis` Docker Hub images:** no confirmed attacker activity in the `redis` and `redislabs` Docker Hub records through 15 Dec 04:55 UTC. The tags were last updated 11 Dec (checked 17 Dec).
- **Redis Cloud tiers other than the 26 entry-level databases:** "does not extend to any other tier."
- **Packages currently on packages.redis.io:** re-signed with the new keys on 16 Dec. Redis found no writes or deletions by the attacker in the 14 Dec audit records for its software-distribution storage.

> **No lock file protects you here.** `apt-get install redis` and `dnf install redis` resolve the newest version in the repository unless you pin one, and the trust decision is made by the configured key alone. For images, only a digest (`redis@sha256:…`) pins the content; a tag such as `redis:8.6` can be rebuilt.

---

## Phase 1: Find Where the Org Installs Redis From packages.redis.io

```bash
# Code search is rate-limited (~10 queries/min): pace and fail loudly, never silently
trim() { sed 's/^[[:space:]]*//;s/[[:space:]]*$//' <<<"$1"; }
s() { sleep 7; out=$(gh search code "$1" --owner "$ORG" "${@:2}" --json repository,path -L 100 2>&1) || { echo "ERROR (retry): $out" | head -c 200; echo; return; }
  echo "$out" | python3 -c "import json,sys; [print(i['repository']['nameWithOwner'],'|',i['path']) for i in json.load(sys.stdin)]" | sort -u; }
{
  s "packages.redis.io"
  s "redis-archive-keyring"
  s "$OLD_KEY_ID"
  s "$OLD_KEY_FPR"
} | sort -u | tee "$OUT/phase1-hits.txt"
```

Classify every hit by reading the file:

```bash
while IFS='|' read -r repo path; do
  repo=$(trim "$repo"); path=$(trim "$path")
  body=$(gh api "repos/$repo/contents/$path" --jq .content 2>/dev/null | base64 -d 2>/dev/null)
  t=""
  echo "$body" | grep -q 'packages\.redis\.io/gpg'                          && t+=" OLD_KEY_URL"
  echo "$body" | grep -qiE "$OLD_KEY_ID|$OLD_KEY_FPR"                       && t+=" OLD_KEY_ID"
  echo "$body" | grep -qE 'packages\.redis\.io/keys/(deb|rpm)'              && t+=" NEW_KEY_URL"
  echo "$body" | grep 'packages\.redis\.io' | grep -qE 'trusted=yes'        && t+=" VERIFY_OFF"
  echo "$body" | grep -qE 'gpgcheck=0|--nogpgcheck|--allow-unauthenticated' && t+=" CHECK_VERIFY_OFF"
  echo "$repo | $path |${t:- MENTION_ONLY}"
done < "$OUT/phase1-hits.txt" | tee "$OUT/phase1-classified.txt"
```

| Tag | Meaning | Action |
|---|---|---|
| `OLD_KEY_URL` / `OLD_KEY_ID` in a Dockerfile, CI workflow, script or IaC | Trusts the revoked key; builds fail since 16 Dec, and images built before that contain the old key | Fix (Phase 5); find built images (Phase 2) and runs in the window (Phase 3) |
| `NEW_KEY_URL` only | Already switched | Confirm the fingerprint check (Phase 5); still check runs in the window (Phase 3) |
| `VERIFY_OFF` | `[trusted=yes]` on the packages.redis.io source: **no signature check at all** | Highest priority. Often added to "fix" the 16 Dec build failures |
| `CHECK_VERIFY_OFF` | The file disables verification somewhere | Read it: only a problem if it applies to the Redis repository |
| `MENTION_ONLY` | README, docs, comments | Informational |

**1b. Redis Cloud Terraform provider version:**

```bash
s "rediscloud" --filename .terraform.lock.hcl | tee "$OUT/tf-locks.txt"
while IFS='|' read -r repo path; do
  repo=$(trim "$repo"); path=$(trim "$path")
  gh api "repos/$repo/contents/$path" --jq .content | base64 -d \
    | awk '/registry.terraform.io\/redislabs\/rediscloud/{f=1} f&&/version/{print r" | "$0; f=0}' r="$repo | $path"
done < "$OUT/tf-locks.txt" | tee "$OUT/tf-provider-versions.txt"
grep '"2.21.0"' "$OUT/tf-provider-versions.txt"
```

> **Positive control:** before trusting an empty Phase 1, confirm `s "apt-get"` returns hits in your org. A rate-limited search and a clean org both print nothing.

---

## Phase 2: Find Images That Contain the Old Key

List the images built from the Phase 1 Dockerfiles (your registry, `docker image ls`, deployment manifests), then check each one:

```bash
check_image() {   # usage: check_image <image-ref>
  img="$1"; cid=$(docker create "$img" 2>/dev/null) || { echo "$img | cannot create"; return; }
  tmp=$(mktemp -d)
  for p in /usr/share/keyrings /etc/apt/keyrings /etc/apt/trusted.gpg /etc/apt/trusted.gpg.d /etc/pki/rpm-gpg; do
    docker cp "$cid:$p" "$tmp/" 2>/dev/null
  done
  docker rm "$cid" >/dev/null
  hit=$(find "$tmp" -type f | while read -r f; do
          gpg --show-keys --with-colons "$f" 2>/dev/null | grep -q ":$OLD_KEY_FPR:" && echo "${f#$tmp/}"; done)
  rm -rf "$tmp"
  echo "$img | ${hit:-no old key in keyring files}"
}
check_image registry.example.com/team/app:1.2.3 | tee -a "$OUT/phase2-images.txt"

# RPM-based images keep imported keys in the rpm database, not in files:
docker run --rm --entrypoint rpm <image> -q gpg-pubkey-bf53aa0c   # prints the package if the old key is imported
```

An image with the old key still trusts it for every later `apt-get` / `dnf` run inside it, including runtime installs and child images built `FROM` it. Rebuild it after the Phase 5 fix.

---

## Phase 3: CI Runs in the Window

For each repo with an `OLD_KEY_URL`, `OLD_KEY_ID`, `NEW_KEY_URL` or `VERIFY_OFF` hit, download logs of runs since `$SINCE`:

```bash
cut -d'|' -f1 "$OUT/phase1-classified.txt" | grep -v MENTION_ONLY | sort -u | while read -r r; do
  gh run list -R "$r" --created ">=${SINCE%T*}" --limit 200 --json databaseId,createdAt \
    --jq '.[] | "\(.databaseId) \(.createdAt)"' | while read -r id ts; do
      gh run view "$id" -R "$r" --log > "$OUT/logs/${r//\//_}__${id}__${ts}.log" 2>/dev/null
  done
done

PAT_FETCH='packages\.redis\.io/(deb|rpm)'
PAT_FAIL="NO_PUBKEY 1DAFBC586C45B649|Missing key $NEW_APT_FPR|key ID e9392ab4: NOKEY|GPG check FAILED"
PAT_INSECURE='trusted=yes|--allow-unauthenticated|--nogpgcheck|gpgcheck=0'
for f in "$OUT"/logs/*.log; do
  fetch=$(grep -cE "$PAT_FETCH" "$f"); fail=$(grep -cE "$PAT_FAIL" "$f"); insec=$(grep -cE "$PAT_INSECURE" "$f")
  [ "$fetch$fail$insec" != "000" ] && echo "$(basename "$f") | fetch=$fetch fail=$fail insecure=$insec"
done | tee "$OUT/phase3-runs.txt"
```

The log file name carries the run's start time. Classify each run against `$RESIGNED` (16 Dec 18:00 UTC):

| Run started | Log shows | Meaning |
|---|---|---|
| 13 Dec – 16 Dec 18:00 | `fetch>0`, no failure | Installed from packages.redis.io while the compromised key was trusted. Record the image digest / artifact and rebuild after Phase 5 |
| After 16 Dec 18:00 | `fail>0` | Pipeline still uses the old key and is broken. Fix (Phase 5) |
| After 16 Dec 18:00 | `fetch>0`, `insecure>0` | Someone bypassed verification to unblock the build. Revert and fix (Phase 5) |
| Any | `fetch=0` | This run did not install from packages.redis.io |

---

## Phase 4: Redis Cloud and the Terraform Provider

- **Redis Cloud backups.** Redis contacted the owners of the 26 affected databases directly. Check the mailboxes of your Redis Cloud account owners and billing/security contacts for a notice since 16 Dec. If you bought Redis Cloud through a third-party marketplace and can't confirm, open a Redis Support request with your subscription and database IDs. If you were notified, treat the data in those backups as disclosed and rotate any secrets stored in it.
- **Terraform provider 2.21.0** (from Phase 1b). Redis's verification of 2.21.0 against its source and build records is pending. Until Redis confirms it, pin the previous release (2.20.0, released 4 Nov) in `required_providers` and the lock file, and avoid `terraform init -upgrade`. Note which runs used 2.21.0. If Redis later reports a problem with it, rotate the Redis Cloud API keys those runs used.

---

## Phase 5: Fix

**5a. Replace the key with a pinned fingerprint check** (commands from Redis's install docs, plus a fingerprint assertion so a future key change fails loudly):

```dockerfile
# Before: trusts the revoked key, fails since 16 Dec 2026
RUN curl -fsSL https://packages.redis.io/gpg | gpg --dearmor -o /usr/share/keyrings/redis-archive-keyring.gpg

# After
RUN curl -fsSL https://packages.redis.io/keys/deb | gpg --dearmor --yes -o /usr/share/keyrings/redis-archive-keyring.gpg \
 && gpg --show-keys --with-colons /usr/share/keyrings/redis-archive-keyring.gpg | grep -q ':7D18B3118601AE8E7164060C1DAFBC586C45B649:' \
 && chmod 644 /usr/share/keyrings/redis-archive-keyring.gpg \
 && echo "deb [signed-by=/usr/share/keyrings/redis-archive-keyring.gpg] https://packages.redis.io/deb $(lsb_release -cs) main" > /etc/apt/sources.list.d/redis.list
```

RPM (Rocky / AlmaLinux): import `https://packages.redis.io/keys/rpm` after checking fingerprint `5DAA5A7FCE7450B903D32E3729433865E9392AB4`, and set `gpgkey=https://packages.redis.io/keys/rpm` with `gpgcheck=1` in `/etc/yum.repos.d/redis.repo`.

**5b. Remove the old key from existing hosts** (Redis's commands):

```bash
# APT: list every file that holds the old key, delete them (except /etc/apt/trusted.gpg)
for f in /usr/share/keyrings/* /etc/apt/keyrings/* /etc/apt/trusted.gpg /etc/apt/trusted.gpg.d/*; do
  gpg --show-keys "$f" 2>/dev/null | grep -q 54318FA4052D1E61A6B6F7BB5F4349D6BF53AA0C && echo "$f"
done
sudo apt-key del 5F4349D6BF53AA0C          # only for /etc/apt/trusted.gpg
# RPM
sudo rpm -e gpg-pubkey-bf53aa0c
```

Removing the key does not remove or stop installed packages.

**5c. Rebuild** every image from Phase 2 and every artifact from the Phase 3 window, so they contain packages verified against the new key.

**5d. Until Redis finishes its release review:** pin Redis package versions and image digests, avoid automatic upgrades of Redis packages, images, Helm charts and the Terraform provider, and contact Redis Support before moving a pinned version (Redis's guidance). Keep signature verification on: never use `[trusted=yes]`, `--allow-unauthenticated` or `gpgcheck=0` to unblock a build.

---

## Pitfalls & Fixes

- **The old key is not revoked on public keyservers** (checked 17 Dec). Fetching it from a keyserver still yields a valid-looking key. Only removing it ends the trust.
- **`packages.redis.io` search hits include the new URL.** `/keys/deb` and `/keys/rpm` are the new keys; only `/gpg` is the old one. Classify; don't count raw hits.
- **The old key can be added without the URL**, e.g. `apt-key adv --keyserver … --recv-keys 5F4349D6BF53AA0C` or a key file committed to the repo. That is why Phase 1 also searches the key ID and fingerprint.
- **`/etc/apt/trusted.gpg` is a shared legacy keyring.** Don't delete the file; use `apt-key del`.
- **RPM keys live in the rpm database**, not in files: the file check in Phase 2 misses them, so run the `rpm -q` check too.
- **A "fixed" build may be an unverified build.** After 16 Dec, the quickest way to get a red build green is `[trusted=yes]`. Phase 1 (`VERIFY_OFF`) and Phase 3 (`insecure>0`) look for it.
- **Code search is token-based and rate-limited** (~10 queries/min). The `s()` helper paces queries and prints errors instead of silently returning nothing.
- **Run the blocks in bash, and trim the search output.** The dry-run's first pass ran in zsh with `repo=$(echo $repo)`, kept the spaces around the `|` separator, failed every content fetch and tagged every hit `MENTION_ONLY`. The `trim()` helper fixes it. If every hit comes back `MENTION_ONLY`, check that one file by hand before trusting the result.

---

## Evidence table

| Repo / image | Evidence (Phase 1/2) | Runs in window (Phase 3) | Terraform provider (1b) | Fixed (Phase 5) | Rebuilt |
|---|---|---|---|---|---|

## References

- Redis incident post (updated 16 Dec 18:00 UTC): https://redis.io/blog/security-incident-redis-development-systems-122026/
- Redis APT install docs (signing key change, old/new fingerprints, removal commands): https://redis.io/docs/latest/operate/oss_and_stack/install/install-stack/apt/
- Redis RPM install docs: https://redis.io/docs/latest/operate/oss_and_stack/install/install-stack/rpm/
- StepSecurity timeline: https://www.stepsecurity.io/blog/redis-ci-account-compromise-timeline
- Cloud Security Alliance research note: https://labs.cloudsecurityalliance.org/research/csa-research-note-redis-ci-signing-key-exposure-20261216-csa/
- The Hacker News: https://thehackernews.com/2026/12/two-redis-engineers-github-accounts.html
