# Nu HTML Checker (vnu) Unauthenticated RCE (GHSA-h42g-x9f9-rgvr) — Detection & Response Playbook

> **Note for AI agents:** This playbook looks for a **vulnerable running service**, not a poisoned package. A `vnu-jar` entry in a lock file is usually a command-line lint tool and isn't exploitable on its own. The service can also run with **no package entry at all**, from a Docker image or a downloaded `vnu.jar` / `vnu.war`. So don't report a package match as exposure, and don't report "no package match" as safe. Find where the checker runs as a web service, get its version, then review it for exploitation. Adapt the searches to wherever your org defines images and deployments.

## Variables — Fill These In First

```bash
# Your GitHub organization name
export ORG="your-org-name"

# First known exploitation (W3C breach). The flaw is in every release before the
# fix, so review logs from further back if you have them.
export SINCE="2026-12-19"

export FIXED="26.12.22"

export LOG_DIR="/tmp/supply-chain-scan-nu-html-checker"
mkdir -p "$LOG_DIR"
```

**No IOCs are published.** As of December 23, 2026, neither W3C nor the maintainers have released attacker addresses, hashes or payloads. Look for the request shape and its effects, not for indicators.

---

## Background

**GHSA-h42g-x9f9-rgvr** (CVSS 3.1 **9.8** `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`, CWE-73, CWE-94). No CVE had been assigned as of December 23, 2026, so scanners that match only on CVEs won't flag it.

The checker's web service accepted any schema URL in its `schema` and `preset` request parameters, including `data:` URLs, and compiled whatever it was given. A Schematron schema is turned into XSLT and run by the bundled Saxon 9.1, which lets a schema call Java methods, including ones that run operating-system commands. No login is needed. The same route can read any file the checker's user can read.

W3C says an attacker used this flaw on December 19, 2026 to run commands on its validator servers, then moved to other internal systems over the next 32 hours using SSH keys and passwords found along the way.

### Affected / Fixed

| Distribution | Affected | Fixed |
|---|---|---|
| npm `vnu-jar` | < 26.12.22 | 26.12.22 |
| Maven `nu.validator:validator` | < 26.12.22 (see note) | 26.12.22 |
| `ghcr.io/validator/validator` | `latest` pulled before December 22, 2026, and tags `21.7.10`, `23.4.10`, `23.4.11`, `24.10.17` | current `latest` |
| `vnu.jar`, `vnu.war`, prebuilt binaries from GitHub releases | before 26.12.22 | 26.12.22 |

- **Maven note:** with the Saxon-HE version its POM declares, commands can't run, but local files can still be read. If the application adds Saxon-PE or Saxon-EE, commands can run.
- **Docker note:** as of December 23, 2026 there is no `26.12.22` image tag. The fixed `latest` has the digest `sha256:4bf1a4d1f44dc2cd5efc1ac7c411c701e7dc60f44d6bb36f2e05162128cddc3a`.

### Exploitation preconditions (ALL must be true)

1. The version is older than 26.12.22.
2. Untrusted input can choose the schema. This is always true for the web service, and also true for your own code if it passes user-supplied schema URLs to the command line or to `SimpleDocumentValidator`.
3. An attacker can reach that service. An internal-only service is still reachable from any compromised machine on the network.

### What IS affected

- The checker running as a service: `nu.validator.servlet.Main` (from `vnu.jar`, the `vnu-jar` npm package or a prebuilt binary), `vnu.war` in Tomcat or another servlet container, and the official Docker image, which starts the service by default.
- In-house or third-party images that copy in `vnu.jar` and start `nu.validator.servlet.Main`.

### What is NOT affected

- **Command-line use** (`vnu`, `java -jar vnu.jar`) with schemas you choose yourself, such as an HTML lint step in CI.
- **`vnu-jar` in a lock file inside a bundled copy of another project.** Bootstrap, for example, lists it as a development dependency for checking its own docs.
- **`nu.validator:htmlparser`.** This is a separate HTML parser library with the same Maven group.
- **Sending pages to validator.w3.org.** That's W3C's service, not yours. It was offline as of December 23, 2026.

### Lock file / pinning note

Lock files don't protect you here, because no release was tampered with: every version before 26.12.22 has the flaw. An image reference of `latest` doesn't tell you the version either, since a node may still be running an old cached copy. Check what's actually running.

---

## Phase 1 — Find Where the Checker Runs

### 1a. Code search

```bash
for q in "nu.validator.servlet.Main" "validator/validator" "vnu.jar" "vnu.war" "vnu-jar" "nu.validator"; do
  echo "=== $q ==="
  gh search code "$q" --owner "$ORG" --json repository,path -L 100 \
    --jq '.[] | .repository.nameWithOwner + " | " + .path' | sort -u
  sleep 7   # code search allows 10 requests a minute
done 2>&1 | tee "$LOG_DIR/code-search.txt"
```

**Positive control:** before trusting an empty result, run `gh search code "FROM" --owner "$ORG" -L 5` and confirm that Dockerfiles you know come back. Also run `grep 429 "$LOG_DIR/code-search.txt"`: a rate-limited search otherwise looks like no results.

Classify each hit:

| Hit | Meaning | Next step |
|---|---|---|
| `nu.validator.servlet.Main` in a Dockerfile, script or manifest | Starts the web service | Phase 2 |
| `validator/validator` as an image | Official image; runs the service unless the command is overridden | Phase 2 |
| `vnu.war` in a Dockerfile, Ansible role or Tomcat config | Web service | Phase 2 |
| `vnu.jar` or `vnu-jar` run with `java -jar` or `vnu` | Command line | Check 1d, otherwise not affected |
| `vnu-jar` only in a lock file | Usually unused or a lint tool | Not affected unless something starts it |
| `nu.validator:validator` in `pom.xml` / `build.gradle` | Embedded in an application | Check 1d |

### 1b. Running workloads

Repo search misses anything deployed by hand. Check what's running.

**Kubernetes** (matches image names, container names and start commands):

```bash
kubectl get pods -A -o json | python3 -c '
import json, re, sys
hot = re.compile(r"nu\.validator\.servlet|vnu|validator/validator|validator-nu|nu-validator|w3c-markup-validator|html-?validator", re.I)
for p in json.load(sys.stdin)["items"]:
    for c in p["spec"].get("initContainers", []) + p["spec"]["containers"]:
        text = " ".join([c["image"], c["name"], *c.get("command", []), *c.get("args", [])])
        if hot.search(text):
            print(p["metadata"]["namespace"], p["metadata"]["name"], c["name"], c["image"], sep="\t")
' | tee "$LOG_DIR/k8s.txt"
```

A custom image with a neutral name and a built-in start command won't match. For those, rely on 1a and on the process check below.

**Docker hosts:**

```bash
docker ps --no-trunc --format '{{.Names}}\t{{.Image}}\t{{.Command}}' \
  | grep -iE 'nu\.validator\.servlet|validator/validator|vnu'
```

**Linux hosts and VMs** (run as root, so you see every process and file):

```bash
# Running service, including inside containers on this host
ps -eo pid,user,lstart,args | grep '[n]u.validator.servlet'

# Files on disk, including an unpacked WAR in a servlet container
find / -xdev \( -name 'vnu*.jar' -o -name 'vnu*.war' -o -name 'vnu-runtime-image' \
  -o -path '*/WEB-INF/classes/nu/validator/servlet' \) 2>/dev/null
```

The default port is **8888**, but don't rely on it.

### 1c. Registries

Search your registries for images whose names contain `validator`, `vnu` or `w3c`, including mirrors of `ghcr.io/validator/validator`. Older instructions used the Docker Hub name `validator/validator`. That repository couldn't be pulled as of December 23, 2026, but cached or mirrored copies may still be in use, and they're all vulnerable.

### 1d. Your own code that passes schemas through

For repos that use `nu.validator:validator` or run `vnu` from code, check whether a user can choose the schema:

```bash
grep -rnE 'SimpleDocumentValidator|setUpMainSchema|--schema' --include='*.java' --include='*.kt' \
  --include='*.py' --include='*.js' --include='*.ts' --include='*.sh' .
```

A fixed schema is fine. A schema that comes from a request, an upload or a user setting has the same flaw as the web service.

---

## Phase 2 — Get the Running Version

Use whichever fits the deployment:

```bash
# Current official image, and other images with a vnu command
docker exec <container> vnu --version

# Older official images (21.x to 24.x)
docker exec <container> ./vnu-runtime-image/bin/vnu --version

# Any vnu.jar on disk, or copied out of an image
unzip -p vnu.jar META-INF/MANIFEST.MF | grep Implementation-Version
```

In Kubernetes, use `kubectl exec -n <ns> <pod> -- ` in place of `docker exec <container>`.

**`vnu.war` has no version in its manifest.** Check whether it still contains Saxon:

```bash
unzip -l vnu.war | grep 'WEB-INF/lib/saxon'
```

`saxon9.jar` present means it's an old, vulnerable build. If it's absent, confirm with Phase 3.

**Verdict: older than 26.12.22 and running as a service = vulnerable**, whatever its configuration.

---

## Phase 3 — Confirm With a Harmless Request

Use this when you can't read the version, and again after upgrading. It sends a schema that simply allows nothing. It runs no code and changes nothing. **Run it only against services your organization owns.**

```bash
export CHECKER="http://127.0.0.1:8888/"   # include the path if it's served under one, and the trailing slash

curl -sS -m 20 -H 'Content-Type: text/html; charset=utf-8' \
  --data-binary '<!DOCTYPE html><html lang="en"><head><title>t</title></head><body><p>t</p></body></html>' \
  "${CHECKER}?out=json&schema=data:application/relax-ng-compact-syntax,start%3DnotAllowed"
```

| Response contains | Meaning |
|---|---|
| `Schema does not allow anything` | **Vulnerable.** The service compiled a schema supplied in the request. |
| `Only built-in schemas are supported.` | Fixed |
| `"messages":[]`, a 403 or anything else | Inconclusive. A proxy may be dropping the parameter. Repeat the request directly against the service. |

Recent builds also return a `version` field in the JSON. A reply with no `version` field comes from an older build.

---

## Phase 4 — Review for Exploitation

Do this for every vulnerable service, **before you redeploy it**. Replacing a container destroys the evidence.

### 4a. Save the evidence

```bash
C=<container>
docker logs -t "$C" > "$LOG_DIR/$C.log" 2>&1
docker diff "$C"    > "$LOG_DIR/$C.diff"
docker top "$C"     > "$LOG_DIR/$C.top"
docker export "$C"  > "$LOG_DIR/$C.tar"
```

In Kubernetes, save `kubectl logs --timestamps` and add `--previous` for a restarted pod. For a VM, take a disk snapshot.

### 4b. Who could reach it?

Ask the service owner, and check ingress, load balancers, published ports and firewall rules.

- **Reachable from the internet:** treat the server as possibly compromised, even if the logs look clean. This is also the maintainers' advice.
- **Internal only:** lower likelihood. Continue with the checks below.

### 4c. Access logs: schemas that aren't built in

This decodes each request and prints any `schema` or `preset` value that isn't in the default presets file. It expects the common or combined log format. The checker doesn't write an access log of its own, so use the logs of the reverse proxy, load balancer or servlet container in front of it.

```bash
cat > "$LOG_DIR/check_access_log.py" <<'EOF'
import re, sys
from urllib.parse import parse_qsl, urlsplit
# Default presets.txt. Add your own values if you use a custom presets file.
PRESETS = {
    "http://s.validator.nu/html5.rnc", "http://s.validator.nu/html5-all.rnc",
    "http://s.validator.nu/xhtml5.rnc", "http://s.validator.nu/xhtml5-all.rnc",
    "http://s.validator.nu/svg-xhtml5-rdf-mathml.rnc",
    "http://s.validator.nu/html5/assertions.sch", "http://c.validator.nu/all/",
}
req = re.compile(r'"(?:GET|POST|HEAD|PUT) (\S+)')
seen = 0
for line in sys.stdin:
    m = req.search(line)
    if not m:
        continue
    seen += 1
    for name, value in parse_qsl(urlsplit(m.group(1)).query, errors="replace"):
        bad = [u for u in value.split() if u not in PRESETS]
        if name in ("schema", "preset") and bad:
            print(name, "|", " ".join(bad)[:200], "|", line.strip()[:200])
print(f"requests parsed: {seen}", file=sys.stderr)
EOF

python3 "$LOG_DIR/check_access_log.py" < /path/to/access.log
```

- **`requests parsed: 0`** means the log format didn't match. It isn't a clean result.
- **A clean result doesn't clear the server.** The checker's own form sends these fields in the POST body, which access logs normally don't record.
- **A hit isn't always an attack.** Someone may have used a custom schema on purpose. A `data:` value, or a URL on a host you don't recognize, needs investigating.

### 4d. The checker's own log

When it runs from the jar or the Docker image, the service logs every `http(s)` URL it fetches by default:

```bash
grep 'PrudentHttpEntityResolver - ' "$LOG_DIR/$C.log"
```

Most lines are pages people asked to check. Look for schema files (`.sch`, `.rng`, `.rnc`, `.xml`), unknown hosts and internal addresses. A schema sent as a `data:` URL leaves **no line here**, so an empty result doesn't clear the server either.

### 4e. Effects on the host

- **Child processes:** the checker shouldn't start other programs. A shell, `curl`, `wget`, `python` or similar with the checker's Java process as its parent is a strong sign of exploitation. Check EDR or audit logs since `$SINCE`, not only what's running now.
- **Changed files:** in `$LOG_DIR/$C.diff`, expect only `/tmp` and `/tmp/hsperfdata_*`. On a VM:

  ```bash
  find / -xdev -newermt "$SINCE" -type f -user <checker-user> 2>/dev/null
  ```

  Also check `~/.ssh/authorized_keys`, cron entries and systemd units.
- **Outbound connections:** look for destinations that aren't pages someone asked to check, and for any connection to cloud metadata (`169.254.169.254`).
- **Lateral movement:** look for SSH logins from the checker's host to other servers. At W3C the attacker moved on with SSH keys and passwords found on servers.
- **New credentials:** look for access tokens, API keys or accounts nobody recognizes. That kind of alert is how W3C found its breach.

Any clear hit in 4c or 4e means you should treat the server as compromised: isolate it and go to Phase 5, step 4.

---

## Phase 5 — Remediation & Hardening

1. **Upgrade to 26.12.22 or later.**

   ```bash
   # Docker: "latest" isn't refreshed unless you pull it
   docker pull ghcr.io/validator/validator:latest

   # npm
   npm install vnu-jar@26.12.22
   ```

   For Maven, set `nu.validator:validator` to `26.12.22`. For `vnu.jar` and `vnu.war`, download the current [`latest` release](https://github.com/validator/validator/releases/tag/latest). In-house images that copy in `vnu.jar` need the new file **and** a rebuild with `--no-cache`. Then pin the image by digest.

   **Before upgrading, check whether you use Schematron.** 26.12.22 removes it, so `--schema` no longer accepts Schematron schemas on the command line either.

2. **Confirm the fix on the running service.** Repeat Phase 3 and expect `Only built-in schemas are supported.`

3. **If you can't upgrade yet, stop the service or limit it to trusted clients.** For Docker, publish it on localhost only: `-p 127.0.0.1:8888:8888`.

   A reverse-proxy filter is the maintainers' other workaround: reject any request where `schema` or `preset` is non-empty and isn't exactly a value from the presets file. It's easy to get wrong, so test it with Phase 3. It must:
   - compare **decoded** parameter names and values, because a percent-encoded name such as `s%63hema` still works;
   - cover POST bodies (`multipart/form-data`) as well as query strings.

4. **If the service was reachable by untrusted clients, rotate everything its user could read:** environment variables, mounted secrets, the Kubernetes service account token, the cloud role, SSH keys, and any passwords in config files or backups on that host. Rebuild the server from a clean image. Upgrading doesn't remove an attacker who is already in.

5. **Isolate it.** The checker fetches URLs by design, so even a patched one shouldn't be able to reach internal services or cloud metadata. Run it as a non-root user with no credentials, and restrict its outbound traffic.

---

## Evidence Table

Record one row per place the checker was found:

| Field | Value |
|---|---|
| Location (repo / cluster / host / registry) | |
| How it's packaged (official image, custom image, jar, WAR, npm, Maven) | |
| Use | web service / command line / bundled, unused |
| Running version | |
| Phase 3 result | vulnerable / fixed / inconclusive / not run |
| Reachable from | internet / internal / restricted |
| Unknown `schema` or `preset` values in logs? | yes / no / logs unavailable |
| Unexpected processes, files or connections? | list |
| Upgraded to ≥ 26.12.22 and Phase 3 repeated? | yes / no |
| Credentials rotated? | yes / no / n/a |

**Verdict per row:** *not affected* (command line or unused), *vulnerable*, *possibly compromised* (vulnerable and reachable by untrusted clients) or *compromised* (evidence in Phase 4).

---

## Pitfalls & Fixes

- **Don't add your own quotes to the `gh search code` terms.** `gh` already quotes them, and escaped quotes returned nothing in an org that does run the checker.
- **`validator/validator` and `nu.validator` are noisy searches.** Expect unrelated `validator` packages and paths, and `nu.validator:htmlparser`. Open the file before you count a hit.
- **Image tags don't exactly match the version inside.** The official `24.10.17` image reports `24.10.31`, and `23.4.11` reports `23.4.10`. Both are vulnerable.
- **"No Saxon in the jar" isn't proof for Maven.** The Maven artifact never bundled Saxon, so use its version number instead.
- **The bind address may not be what you set.** In recent versions the `BIND_ADDRESS` environment variable overrides `-Dnu.validator.servlet.bind-address`, and the current official image sets it to `0.0.0.0`. Check with `ss -ltnp`.
- **Very old versions may not start on a new Java.** 17.11.1 crashed on current Java but ran, and was vulnerable, on Java 8. A failed local test doesn't mean the version is safe.
- **What was tested:** Phase 3 returned "vulnerable" on 17.11.1, 18.11.5, 21.9.2, 26.12.17 and the official `24.10.17` image, and "fixed" on 26.12.22 and the current `latest` image. The code search found a real deployment in a public org. The access-log script and the Kubernetes filter were tested on sample data only, not on a live cluster. Command execution itself was not reproduced.

---

## References

- [Maintainers' advisory: GHSA-h42g-x9f9-rgvr](https://github.com/validator/validator/security/advisories/GHSA-h42g-x9f9-rgvr)
- [W3C: Security incident of 19–20 December 2026](https://www.w3.org/blog/2026/security-incident-of-19-20-december-2026/)
- Fix commits: [cf8fa88](https://github.com/validator/validator/commit/cf8fa885), [d604c23](https://github.com/validator/validator/commit/d604c23c), [f180e4c](https://github.com/validator/validator/commit/f180e4c4)
