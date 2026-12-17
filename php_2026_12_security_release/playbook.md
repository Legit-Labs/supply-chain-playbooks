# PHP December 2026 Security Release — 15 CVEs, 5 Critical (PHP 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1) — Detection & Response Playbook

> **Note for AI agents:** This playbook finds a **vulnerable deployed runtime**, not a poisoned dependency. The flaws are in the PHP interpreter, so the thing to find is **every place PHP runs** (container images, Kubernetes workloads, hosts), the **exact patch level** each one runs, and then **which of the five critical flaws can actually be reached** there. Each critical flaw needs a specific, mostly non-default setup, so Phase 3 checks those conditions per deployment instead of treating every old PHP build as equally urgent. Two things make this different from a normal SCA follow-up. First, **dependency scanning will not find it**: the PHP runtime is not a package in any lock file, and the `"php"` entry in `composer.json` is a constraint, not the installed version. Second, **floating image tags are not versions**: `php:8.3-apache` pulled last week is 8.3.37 (vulnerable); pulled today it is 8.3.38 (patched).
>
> Commands use the GitHub CLI and `kubectl` by default. Adapt the discovery step for GitLab / Bitbucket and the runtime steps for ECS, Nomad, or plain Docker hosts (`docker exec -i <container> sh -s < script`) — the logic is the same.

## Scope — What This Playbook Covers and What It Doesn't

**Validated** on 2026-12-17 in a Kubernetes lab (kind) with vulnerable and patched controls:

| Area | What was checked |
|---|---|
| Version classifier (`classify.py`) | 13 version strings: every fixed boundary on all five branches, EOL 8.1, Debian `~deb13u1` and Alpine `-rN` builds, an unknown future branch |
| Version from image config (2a) | `php:8.3.37-apache`, `php:8.5.13-zts`, `php:8.6.1-fpm` and a custom image built `FROM php:8.4.28-fpm`, read from the registry with `docker buildx imagetools` (no pull) |
| Exposure check (`exposure.sh`, Phase 3a) | `php:8.3.37-apache` with a PHP-backed `ErrorDocument 400` and a `virtual()` include (both found); PHP-FPM 8.4.28 with the JIT enabled, a `zh_CN.GBK` locale, `setlocale()` + `escapeshellcmd()` + `mail()` with a 5th argument, `getTransitions()` with request input, and a `charset=gb18030` DSN (all found); patched FPM 8.4.29 control |
| In-place confirmation (`selftest.sh`, Phase 3b) | CVE-2026-128988 and CVE-2026-151070 escaping behaviour: **vulnerable on 8.4.28, correct on 8.4.29**, against a real MySQL 8.4 server whose default charset is `gb18030` |
| `escapeshellarg()` route of CVE-2026-128988 | PHP in UTF-8, bash in `zh_CN.GB18030`: a second argument ran as a command on 8.4.28; quoted correctly on 8.4.29 |
| Distro and older builds | Debian 13 `php8.4-fpm`: the CLI reported the JIT off while the FPM settings turned it on (3a's "Web SAPI settings" shows it), and the default `clear_env` kept the container's `LC_ALL` from the shell (official `php:*-fpm` passed it through). `php:8.4.28-alpine`: `libc: musl`. 3a and 3b run on `php:7.3-apache` and `php:5.6-cli` |

**Covered by instructions, not lab-tested** — org-wide discovery (Phase 1, same searches as the validated [php2shell](../php2shell/playbook.md) playbook), RHEL / Ubuntu-packaged PHP, the compromise review (Phase 4), Windows guidance.

**Not covered** — a clean result says nothing about these:

- **Exploit-specific detection.** No exploitation in the wild and no IOCs are published (as of 2026-12-17). Phase 4 hunts on behavior.
- **Images that are not running.** Feed your registry's image list into 2a to cover built-but-not-deployed images.
- **Serverless and managed PHP** (Lambda/Bref, Cloud Run, App Service, managed hosting) — check the runtime version with the provider.
- **Windows** PHP (IIS / `php-cgi.exe`). The commands are Linux-only. CVE-2026-128988 also applies on Windows with a double-byte ANSI code page (932, 936, 949, 950); check those hosts by hand.
- **Third-party code you don't deploy from a scanned path.** Phase 3a greps the application directories inside each container; set `APP_DIRS` if your code lives elsewhere.

---

## Variables — Fill These In First

```bash
# Your GitHub organization name
export ORG="your-org-name"

# Released and disclosed 2026-12-17 (14:00 UTC). No exploitation reported as of that date.
export SINCE="2026-12-17T00:00:00Z"
export SINCE_DAYS=$(python3 -c 'import datetime; print((datetime.date.today() - datetime.date(2026, 12, 17)).days + 1)')

# Kubernetes context to check - always pass it explicitly
export KCTX="your-cluster-context"

# No attacker IPs, domains or hashes published (as of 2026-12-17).

export LOG_DIR="/tmp/supply-chain-scan-php-2026-12"
mkdir -p "$LOG_DIR"
```

Version classifier used throughout — paste it once:

```bash
cat > "$LOG_DIR/classify.py" <<'EOF'
import re, sys
FIXED = {(8, 6): 1, (8, 5): 14, (8, 4): 29, (8, 3): 38, (8, 2): 37}
for raw in sys.argv[1:]:
    m = re.match(r"^\D*(\d+)\.(\d+)\.(\d+)", raw)
    if not m:
        print(f"{raw}\tUNKNOWN (no x.y.z - floating tag? resolve it)"); continue
    maj, mnr, pat = map(int, m.groups())
    if (maj, mnr) in FIXED:
        v = "PATCHED" if pat >= FIXED[(maj, mnr)] else "VULNERABLE"
    elif (maj, mnr) < (8, 2):
        v = "VULNERABLE-EOL (no official fix; check vendor backport)"
    else:
        v = "UNKNOWN (newer branch - check php.net)"
    if re.search(r"(ubuntu|deb\d|el\d|\.module|-r\d+$)", raw):
        v += " | distro build: confirm against the distro tracker"
    print(f"{raw}\t{v}")
EOF
python3 "$LOG_DIR/classify.py" 8.4.28 8.4.29 8.6.0 8.1.34 8.4.27-1~deb13u1   # sanity check
```

Expected: `8.4.28` / `8.6.0` VULNERABLE, `8.4.29` PATCHED, `8.1.34` VULNERABLE-EOL, the Debian build VULNERABLE + "confirm against the distro tracker".

---

## Background

On 2026-12-17 the PHP project released **8.2.37, 8.3.38, 8.4.29, 8.5.14 and 8.6.1**, fixing the same **15 security advisories** on every supported branch. Most of the affected code dates back to PHP 4 and 5.

### Affected / Fixed

| Branch | Affected | Fixed |
|---|---|---|
| 8.6 | 8.6.0 | **8.6.1** |
| 8.5 | 8.5.0 – 8.5.13 | **8.5.14** |
| 8.4 | 8.4.0 – 8.4.28 | **8.4.29** |
| 8.3 | 8.3.0 – 8.3.37 | **8.3.38** |
| 8.2 | 8.2.0 – 8.2.36 | **8.2.37** — 8.2 reaches end of life on **2026-12-31**, so plan the move to 8.3 or later |
| 8.1 and older | all | **No official release** — upgrade, or a distro / LTS vendor backport |

Distribution packages with the fix (as of 2026-12-17): Debian 13 `php8.4` **8.4.29-1~deb13u1** (DSA-6720-1), Debian 12 `php8.2` **8.2.37-1~deb12u1** (DLA-4993-1). Official `php:*` Docker images for all five fixed versions were published the same day. Ubuntu, RHEL and Alpine: check the vendor tracker.

### The five critical flaws — and what makes each one reachable

| CVE (advisory) | Component | Reachable only when | Impact |
|---|---|---|---|
| **CVE-2026-128988** ([GHSA-8w5p-3fr7-83xp](https://github.com/php/php-src/security/advisories/GHSA-8w5p-3fr7-83xp)) | `escapeshellcmd()`, fifth argument of `mail()`; `escapeshellarg()` with a GB18030 shell | Request data reaches one of them **and** PHP or `/bin/sh` runs in a legacy multibyte charset (GBK, GB18030, Big5, Shift_JIS, EUC-TW) — set by `setlocale()` in the app, or inherited by a locale-aware shell such as **bash** through `LANG` / `LC_*`. `escapeshellarg()` is exposed only when the shell decodes the command as **GB18030** and PHP does not: a byte with the high bit set followed by a digit takes the closing quote. Not on Alpine / musl (see Pitfalls). Windows: double-byte ANSI code page | Unauthenticated command execution |
| **CVE-2026-151070** ([GHSA-2pc2-jj6q-5rph](https://github.com/php/php-src/security/advisories/GHSA-2pc2-jj6q-5rph)) | mysqlnd escaping | The MySQL **connection** charset is `gb18030` — set explicitly, **or inherited from a server whose default charset is gb18030** — and the app uses `mysqli_real_escape_string()`, `PDO::quote()` or PDO emulated prepares (the PDO_MySQL default) | Unauthenticated SQL injection |
| **CVE-2026-151113** ([GHSA-6mvj-rw88-vq2q](https://github.com/php/php-src/security/advisories/GHSA-6mvj-rw88-vq2q)) | Apache module (`mod_php`) | PHP runs inside Apache **and** a local `ErrorDocument` (demonstrated: `ErrorDocument 400 /err.php`) is handled by PHP. One malformed chunked multipart request triggers it. PHP-FPM / CGI not affected | Worker crash; command execution demonstrated (needs an ASLR bypass) |
| **CVE-2026-150630** ([GHSA-q3c8-9r63-7m6r](https://github.com/php/php-src/security/advisories/GHSA-q3c8-9r63-7m6r)) | Apache module (`mod_php`) | PHP runs inside Apache **and** the app includes PHP through `virtual()` or SSI; the attacker aborts the include (fatal error or closed connection). PHP-FPM / CGI not affected | Crash, memory disclosure; command execution demonstrated in a controlled app |
| **CVE-2026-150691** ([GHSA-72xx-jh52-448m](https://github.com/php/php-src/security/advisories/GHSA-72xx-jh52-448m)) | OPcache JIT | The JIT is **enabled** (off by default) and a process is killed mid-compilation — an attacker cannot cause this directly; most practical with a threaded Apache + ZTS PHP | Persistent worker crashes; possible memory corruption |

**High:** CVE-2026-150185 — `escapeshellarg()` / `escapeshellcmd()` hang worker threads on **ZTS builds** with a legacy multibyte locale (DoS; non-ZTS glibc builds such as PHP-FPM on most distros are not affected). CVE-2026-150739 — `DateTimeZone::getTransitions()` / `timezone_transitions_get()` with a request-controlled timestamp (DoS). CVE-2024-8928 — aborted uploads leave temporary files behind in **CGI, FPM and LiteSpeed** (disk exhaustion, unauthenticated).

**Medium:** CVE-2026-150690 (OPcache cache type confusion, worker crash), CVE-2026-151055 / CVE-2026-151056 (crafted WSDL crashes `SoapClient` / `SoapServer`), CVE-2026-151083 (mysqlnd over-read to a malicious MySQL server), CVE-2026-151112 (PDO Firebird memory to a malicious server), CVE-2026-150387 (XSS in the sample PHP-FPM `status.html`), CVE-2026-150728 (session files handler path-existence leak in strict mode).

### What IS affected

- Every PHP build below the fixed version for its branch, **including every image built from `php:*` before 2026-12-17** and every image that installs PHP from a distro repo without the fixed package.
- Images that embed PHP without saying so: `wordpress`, `drupal`, `nextcloud`, `matomo`, `phpmyadmin`, `mediawiki`, `bitnami/*` PHP apps, `serversideup/php`, `webdevops/php*`, `linuxserver/*` PHP apps.

### What is NOT affected

- Builds at or above 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1, or distro builds the vendor tracker marks fixed.
- **Composer packages.** No package in `composer.lock` contains the vulnerable code.
- For the two `mod_php` flaws: PHP-FPM, PHP-CGI and FrankenPHP deployments.
- For CVE-2026-151070: connections whose charset is `utf8mb4` or anything other than `gb18030`, even if tables store `gb18030` data.

### Exploitation status — as of 2026-12-17

No exploitation in the wild reported; none of the 15 CVEs is in CISA KEV. The advisories publish the trigger byte sequences for both escaping bypasses and state that command execution was demonstrated for both `mod_php` flaws.

---

## Phase 1 — Discover PHP Deployments Across the Org

PHP is rarely visible to SCA. GitHub code search allows **10 requests per minute** — define this helper once; it paces requests and fails loudly (a rate-limited search with stderr hidden looks exactly like "no PHP here"):

```bash
ghs() {
  local out i
  for i in 1 2 3 4 5; do
    if out=$(gh search code "$@" --json repository,path,textMatches -L 1000 2>&1); then
      printf '%s\n' "$out"; sleep 7; return 0
    fi
    case "$out" in
      *"rate limit"*) echo "rate-limited on [$*], waiting 60s" >&2; sleep 60 ;;
      *) echo "SEARCH FAILED [$*]: $out" >&2; return 1 ;;
    esac
  done
  echo "SEARCH FAILED [$*]: still rate-limited after 5 tries" >&2; return 1
}
```

**1a. Dockerfiles that ship PHP**

```bash
# Positive control first — must return results, or the search is broken
ghs "FROM" --owner "$ORG" --filename Dockerfile | python3 -c "import json,sys; print('control hits:', len(json.load(sys.stdin)))"

for f in Dockerfile Containerfile; do
  ghs "php" --owner "$ORG" --filename "$f"
done | python3 -c "
import json, sys, re
pat = re.compile(r'(FROM\s+\S*(php|wordpress|drupal|joomla|nextcloud|matomo|phpmyadmin|mediawiki)\S*|apt-get install[^\n]*\bphp|apk add[^\n]*\bphp|(dnf|yum) install[^\n]*\bphp|libapache2-mod-php|php-fpm|docker-php-ext)', re.I)
seen = set()
for line in sys.stdin:
    for i in json.loads(line):
        frag = ' '.join(m.get('fragment', '') for m in i.get('textMatches', []))
        if pat.search(frag):
            k = (i['repository']['nameWithOwner'], i['path'])
            if k not in seen:
                seen.add(k); print(k[0], '|', k[1])
" | tee "$LOG_DIR/dockerfile-hits.txt"
```

**1b. Deployment manifests and PHP apps**

```bash
for q in "image: php" "image: wordpress" "image: drupal" "image: nextcloud" \
         "bitnami/wordpress" "serversideup/php" "webdevops/php" "php-fpm" "fastcgi_pass"; do
  echo "=== $q ==="
  ghs "$q" --owner "$ORG" | \
    python3 -c "import json,sys,re; [print(i['repository']['nameWithOwner'],'|',i['path']) for i in json.load(sys.stdin) if not re.search(r'(\.(md|rst|txt|php)$|(^|/)(tests?|docs?)/)', i['path'])]" | sort -u
done | tee "$LOG_DIR/manifest-hits.txt"

ghs "php" --owner "$ORG" --filename composer.json | \
  python3 -c "import json,sys; [print(i['repository']['nameWithOwner'],'|',i['path']) for i in json.load(sys.stdin)]" | \
  sort -u | tee "$LOG_DIR/composer-repos.txt"
```

**1c. Code that reaches the critical flaws** — repos to prioritize in Phase 3:

```bash
for q in "escapeshellcmd" "gb18030" "getTransitions" "timezone_transitions_get" "opcache.jit"; do
  echo "=== $q ==="
  ghs "$q" --owner "$ORG" | python3 -c "import json,sys; [print(i['repository']['nameWithOwner'],'|',i['path']) for i in json.load(sys.stdin)]" | sort -u
done | tee "$LOG_DIR/trigger-code-hits.txt"
for q in "virtual" "setlocale"; do
  echo "=== $q (PHP only) ==="
  ghs "$q" --owner "$ORG" --language PHP | python3 -c "import json,sys; [print(i['repository']['nameWithOwner'],'|',i['path']) for i in json.load(sys.stdin)]" | sort -u
done | tee -a "$LOG_DIR/trigger-code-hits.txt"
ghs "ErrorDocument" --owner "$ORG" | python3 -c "import json,sys; [print(i['repository']['nameWithOwner'],'|',i['path']) for i in json.load(sys.stdin)]" | sort -u | tee -a "$LOG_DIR/trigger-code-hits.txt"
```

**1d. Running workloads — the source of truth**

```bash
kubectl --context "$KCTX" get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}{"\t"}{.metadata.name}{"\t"}{range .spec.containers[*]}{.image}{" "}{end}{"\n"}{end}' \
  > "$LOG_DIR/k8s-pods.tsv"
cut -f3 "$LOG_DIR/k8s-pods.tsv" | tr ' ' '\n' | sort -u | grep -v '^$' > "$LOG_DIR/k8s-images.txt"
wc -l "$LOG_DIR/k8s-images.txt"
```

Do **not** filter this list by name — 2a checks every image for a PHP runtime. Classify Phase 1 hits: running workload / Helm release → Phase 2; Dockerfile that builds from or installs PHP → find the deployed image; multi-stage Dockerfile that only runs `composer install` in a build stage → classify by the **final** `FROM`.

---

## Phase 2 — Resolve the PHP Version Each Deployment Actually Runs

**2a. From the image, without running it**

Official `php:*` images, and every image built `FROM` them, carry `PHP_VERSION`; the image command tells you the SAPI.

```bash
# crane (go-containerregistry) or `docker buildx imagetools` read the config from the registry
# without pulling; `docker image inspect` covers images already pulled locally
while read -r img; do
  cfg=$(crane config "$img" 2>/dev/null || docker buildx imagetools inspect "$img" --format '{{json .Image}}' 2>/dev/null || docker image inspect "$img" 2>/dev/null) || { printf '%s\tUNREADABLE\n' "$img"; continue; }
  printf '%s' "$cfg" | python3 -c "
import json, sys
d = json.load(sys.stdin); d = d[0] if isinstance(d, list) else d
if 'config' not in d and 'Config' not in d: d = d.get('linux/amd64') or next(iter(d.values()))
c = d.get('config') or d.get('Config') or {}
env = dict(e.split('=', 1) for e in c.get('Env') or [] if '=' in e)
v = env.get('PHP_VERSION')
if v:
    cmd = ' '.join((c.get('Entrypoint') or []) + (c.get('Cmd') or []))
    sapi = 'mod_php' if 'apache2' in cmd else 'fpm' if 'php-fpm' in cmd else 'frankenphp' if 'frankenphp' in cmd else 'other:' + cmd
    print('$img', v, sapi, sep='\t')
"
done < "$LOG_DIR/k8s-images.txt" | tee "$LOG_DIR/image-php-versions.tsv"

awk -F'\t' 'NF == 3 {print $2}' "$LOG_DIR/image-php-versions.tsv" | sort -u | xargs python3 "$LOG_DIR/classify.py"
grep UNREADABLE "$LOG_DIR/image-php-versions.tsv"   # resolve by hand: registry auth, or 2b
```

An image with no `PHP_VERSION` may still contain PHP (distro packages, bitnami, custom builds) — 2b covers those. The image config does **not** tell you whether a build is ZTS; Phase 3a does.

**2b. From the running container (authoritative)**

```bash
kubectl --context "$KCTX" exec -n <ns> <pod> -- sh -c \
  'for b in php php-cgi frankenphp /opt/bitnami/php/bin/php $(ls /usr/bin/php[0-9]* /usr/sbin/php-fpm* /usr/local/sbin/php-fpm 2>/dev/null); do command -v $b >/dev/null 2>&1 && echo "$b: $($b -v 2>/dev/null | head -1)"; done;
   dpkg-query -W -f="\${db:Status-Abbrev}\t\${Package}\t\${Version}\n" "php*" "libapache2-mod-php*" 2>/dev/null | grep "^ii"; apk info -v 2>/dev/null | grep -E "^php"; rpm -qa "php*" 2>/dev/null; true'
```

**2c. Verdict.** Run every version through `classify.py`. For distro builds the tracker is authoritative (Debian: `https://security-tracker.debian.org/tracker/CVE-2026-128988`; Ubuntu: `https://ubuntu.com/security/CVE-2026-128988`; RHEL: `https://access.redhat.com/security/cve/CVE-2026-128988`). Every `VULNERABLE` / `VULNERABLE-EOL` deployment goes to Phase 3.

---

## Phase 3 — Which Critical Flaws Are Reachable Here?

A vulnerable version is a finding regardless — this phase sets the priority.

**3a. Exposure check** — one script, run inside each vulnerable container. It reads the effective PHP settings, the running SAPI, the Apache and FPM configuration, installed locales, and greps the application code and config for the calls each flaw needs. Write it once:

```bash
cat > "$LOG_DIR/exposure.sh" <<'EOF'
# PHP December 2026 security release - exposure check. Run inside the container: sh -s < exposure.sh
APP_DIRS="${APP_DIRS:-/var/www /app /srv /opt/app-root/src /usr/share/nginx/html}"
LEGACY='gbk|gb18030|gb2312|big5|sjis|shift_?jis|euctw|euc-tw|cp93[26]|cp949|cp950'
PHP=$(command -v php || ls /usr/bin/php[0-9]* /usr/local/bin/php 2>/dev/null | head -1)
[ -n "$PHP" ] || { echo "NO PHP BINARY FOUND - not a PHP runtime (or a non-standard path)"; exit 0; }

echo "== Runtime (CLI settings: $("$PHP" --ini 2>/dev/null | grep -i '^Loaded Configuration File' | sed 's/.*:[[:space:]]*//'))"
"$PHP" -r '
$e = function ($x) { return extension_loaded($x) ? "yes" : "no"; };
echo "php_version=", PHP_VERSION, "  zts=", PHP_ZTS ? "yes" : "no", "\n";
foreach (["mysqlnd","mysqli","pdo_mysql","soap","pdo_firebird","session","Zend OPcache"] as $x) echo "ext.$x=", $e($x), "  ";
echo "\n";
$jit = ini_get("opcache.jit"); $buf = ini_get("opcache.jit_buffer_size");
$on = $e("Zend OPcache") === "yes" && filter_var(ini_get("opcache.enable"), FILTER_VALIDATE_BOOLEAN)
      && $buf !== false && (int)$buf !== 0 && !in_array(strtolower((string)$jit), ["", "0", "off", "disable", "false"], true);
echo "jit_effective=", $on ? "ON" : "off", " (opcache.enable=", var_export(ini_get("opcache.enable"), true), " opcache.jit=", var_export($jit, true), " jit_buffer_size=", var_export($buf, true), ")\n";
foreach (["mail.force_extra_parameters","sendmail_path","session.save_handler","session.use_strict_mode"] as $k) echo "ini.$k=", var_export(ini_get($k), true), "\n";
'

echo "== Web SAPI settings (the CLI above can load a different php.ini than PHP-FPM or mod_php)"
FPM=$(ls /usr/local/sbin/php-fpm /usr/sbin/php-fpm* 2>/dev/null | head -1)
[ -n "$FPM" ] && "$FPM" -i 2>/dev/null | grep -E '^(Loaded Configuration File|opcache\.(enable|jit|jit_buffer_size)|mail\.force_extra_parameters|sendmail_path) ' | sed "s|^|fpm: |"
for d in /etc/php/*/fpm /etc/php/*/apache2 /etc/php.d /etc/php*/php-fpm.d /etc/php-fpm.d /etc/php-fpm.conf /usr/local/etc/php-fpm.d /usr/local/etc/php-fpm.conf /etc/apache2 /etc/httpd /usr/local/apache2/conf; do [ -e "$d" ] && grep -rHiE '^[^;#]*(opcache\.(enable|jit|jit_buffer_size)|mail\.force_extra_parameters|sendmail_path)' "$d" 2>/dev/null; done
for d in $APP_DIRS; do [ -d "$d" ] && find "$d" -name .htaccess -exec grep -HiE '^[^#]*php_(admin_)?(value|flag)[^#]*(opcache\.jit|sendmail_path|mail\.force_extra_parameters)' {} + 2>/dev/null; done

echo "== Server processes (SAPI) and locale"
for p in /proc/[0-9]*; do
  c=$(cat $p/comm 2>/dev/null)
  case "$c" in apache2|httpd|php-fpm*|frankenphp|lsphp*|php|php[0-9]*|php-cgi*) echo "$c";; esac
done | sort | uniq -c
echo "container env: $(env | grep -E '^(LANG|LC_ALL|LC_CTYPE)=' | tr '\n' ' ')"
for f in /etc/apache2/envvars /etc/sysconfig/httpd; do [ -f "$f" ] && grep -HE '^[^#]*(LANG|LC_ALL|LC_CTYPE)=' "$f"; done
for d in /usr/local/etc/php-fpm.d /etc/php/*/fpm/pool.d /etc/php*/php-fpm.d /etc/php-fpm.d; do [ -d "$d" ] && grep -rHiE '^[^;]*(env\[(LANG|LC_ALL|LC_CTYPE)\]|clear_env)' "$d"; done
command -v apache2ctl >/dev/null 2>&1 && echo "apache modules: $(apache2ctl -M 2>/dev/null | grep -iE 'php|mpm_' | tr -s ' \n' ' ')"
command -v httpd >/dev/null 2>&1 && echo "httpd modules: $(httpd -M 2>/dev/null | grep -iE 'php|mpm_' | tr -s ' \n' ' ')"

echo "== CVE-2026-151113 / CVE-2026-150630 (mod_php): local ErrorDocuments, SSI"
for d in /etc/apache2 /etc/httpd /usr/local/apache2/conf; do [ -d "$d" ] && grep -RHiE '^[[:space:]]*ErrorDocument[[:space:]]+[0-9]+[[:space:]]+/' "$d" 2>/dev/null; done
for d in $APP_DIRS; do [ -d "$d" ] && find "$d" -name .htaccess -exec grep -HiE '^[[:space:]]*ErrorDocument[[:space:]]+[0-9]+[[:space:]]+/' {} + 2>/dev/null; done
for d in /etc/apache2/apache2.conf /etc/apache2/conf-enabled /etc/apache2/sites-enabled /etc/apache2/mods-enabled /etc/httpd/conf /etc/httpd/conf.d /usr/local/apache2/conf; do [ -e "$d" ] && grep -RHiE '^[[:space:]]*Options[^#]*Includes' "$d" 2>/dev/null; done
for d in $APP_DIRS; do [ -d "$d" ] && find "$d" -name .htaccess -exec grep -HiE '^[[:space:]]*Options[^#]*Includes' {} + 2>/dev/null; done

echo "== CVE-2026-128988 / CVE-2026-150185: legacy multibyte locales and the shell"
echo "/bin/sh -> $(readlink -f /bin/sh 2>/dev/null)"
ls /lib/ld-musl-* >/dev/null 2>&1 && echo "libc: musl - UTF-8 only, the legacy-charset routes of 128988 / 150185 do not apply"
echo "installed legacy-charset locales: $(locale -a 2>/dev/null | grep -iE "$LEGACY" | tr '\n' ' ')"

echo "== Application code (APP_DIRS: $APP_DIRS)"
scan() {
  label=$1; pat=$2
  hits=$(for d in $APP_DIRS; do [ -d "$d" ] && find "$d" -type f \( -name '*.php' -o -name '*.inc' -o -name '*.ini' -o -name '*.env' -o -name '.env*' -o -name '*.yml' -o -name '*.yaml' -o -name '*.json' -o -name '*.conf' -o -name '*.shtml' \) ! -path '*/..*' -exec grep -HniE "$pat" {} + 2>/dev/null; done)
  n=$(printf '%s' "$hits" | grep -c . )
  echo "-- $label: $n hit(s)"; printf '%s\n' "$hits" | grep . | head -20
}
scan "setlocale() with a legacy charset [128988, 150185]" "setlocale[[:space:]]*\(.*($LEGACY)"
scan "escapeshellcmd() [128988]" 'escapeshellcmd[[:space:]]*\('
scan "escapeshellarg() [128988 with a GB18030 shell; 150185 on ZTS]" 'escapeshellarg[[:space:]]*\('
scan "mail() calls - check for a 5th argument [128988]" '(^|[^a-z_>:$])mail[[:space:]]*\('
scan "gb18030 anywhere in code/config [151070]" 'gb18030'
scan "virtual() [150630]" '(^|[^a-z_>:$])virtual[[:space:]]*\('
scan "SSI include virtual [150630]" '<!--#include[[:space:]]+virtual'
scan "getTransitions / timezone_transitions_get [150739]" '(getTransitions|timezone_transitions_get)[[:space:]]*\('
scan "SoapClient / SoapServer [151055, 151056]" 'new[[:space:]]+\\?Soap(Client|Server)'
echo "-- gb18030 in the container environment or PHP-FPM pool config [151070]:"
env | grep -i gb18030 | sed 's/=.*gb18030/=...gb18030/I'
for d in /usr/local/etc/php-fpm.d /etc/php/*/fpm/pool.d /etc/php*/php-fpm.d /etc/php-fpm.d; do [ -d "$d" ] && grep -rHi gb18030 "$d"; done
echo "-- PHP-FPM sample status.html in a web root [150387]:"
for d in $APP_DIRS; do [ -d "$d" ] && find "$d" -name 'status.html' -exec grep -l 'php-fpm' {} + 2>/dev/null; done
true
EOF
```

Run it (set `APP_DIRS` if your code is not under the default paths):

```bash
kubectl --context "$KCTX" exec -i -n <ns> <pod> -c <container> -- sh -s < "$LOG_DIR/exposure.sh" | tee "$LOG_DIR/<ns>_<pod>_exposure.txt"
# custom code location:
kubectl --context "$KCTX" exec -i -n <ns> <pod> -- env APP_DIRS="/srv/app" sh -s < "$LOG_DIR/exposure.sh"
```

Read the output against this table:

| Flaw | Reachable if the output shows |
|---|---|
| CVE-2026-151113 (`mod_php`) | `php_module` in the Apache modules **and** an `ErrorDocument <code> /<path>` line whose target is handled by PHP (`.php`, or a path rewritten to PHP) |
| CVE-2026-150630 (`mod_php`) | `php_module` **and** a `virtual()` hit, or an `Options … Includes` line plus `<!--#include virtual` in a page that includes PHP |
| CVE-2026-128988 | An `escapeshellcmd()` hit, or a `mail()` call with a **5th argument** (`-f` sender, also used by PHPMailer / Symfony Mailer with the `mail` transport), or an `escapeshellarg()` hit when the shell locale is GB18030, **and** a legacy-charset locale that is used: a `setlocale()` hit with that charset, or a `LANG` / `LC_*` legacy value that reaches the shell, with `/bin/sh -> bash`. For `mod_php` that is the container env or Apache `envvars`. For PHP-FPM it is the pool's `env[...]` lines, plus the container env only when the pool sets `clear_env = no` (official `php:*-fpm` images do, in `docker.conf`; distro packages keep the default `yes`, which empties the worker environment). Not reachable when 3a prints `libc: musl` |
| CVE-2026-151070 | `ext.mysqlnd=yes` with `mysqli` or `pdo_mysql`, **and** `gb18030` in code, config or env — **or** an unknown connection charset: confirm with 3b |
| CVE-2026-150691 | `jit_effective=ON`, **or** the "Web SAPI settings" section turns the JIT on for the web server (`opcache.jit` other than `disable` / `off` / `0` / empty, with a non-zero `opcache.jit_buffer_size` — on 8.4+ the buffer defaults to 64M). The web server's settings win over the CLI's |
| CVE-2026-150185 (high) | `zts=yes` **and** an `escapeshellarg()` / `escapeshellcmd()` hit **and** a legacy-charset `setlocale()`, and no `libc: musl` line |
| CVE-2026-150739 (high) | A `getTransitions` / `timezone_transitions_get` hit that takes request input |
| CVE-2024-8928 (high) | The SAPI is `php-fpm`, `php-cgi` or `lsphp` (every FPM deployment) |

**3b. Confirm the escaping flaws in place (optional, harmless)** — runs the deployment's own PHP against the trigger byte sequences from the advisories. It only escapes strings: nothing is executed and no query other than `SELECT @@character_set_connection` is sent. The MySQL part runs only when `DB_DSN` is set; pass the application's credentials the way it reads them.

```bash
cat > "$LOG_DIR/selftest.sh" <<'EOF'
# Confirms the two escaping bugs in place, with the deployment's own PHP. Harmless: it only escapes strings.
PHP=$(command -v php || ls /usr/bin/php[0-9]* /usr/local/bin/php 2>/dev/null | head -1)
echo "== CVE-2026-128988: escapeshellcmd() under each installed legacy-charset locale"
"$PHP" -r '
$locs = array_filter(explode("\n", (string) shell_exec("locale -a 2>/dev/null")), function ($l) { return preg_match("/gbk|gb18030|gb2312|big5|sjis|shift_?jis|euctw|cp93[26]|cp949|cp950/i", $l); });
if (!$locs) { echo "no legacy-charset locale installed: PHP-side trigger not possible here (shell-side: check the shell locale)\n"; exit; }
foreach ($locs as $l) {
  if (preg_match("/euctw|euc-tw|gb2312/i", $l)) { echo "$l: PHP-side check not applicable (no ASCII trail bytes) - shell-side route only\n"; continue; }
  if (!setlocale(LC_CTYPE, $l)) { echo "$l: setlocale failed\n"; continue; }
  $bad = false;
  foreach (["\x81", "\xA4", "\xB5"] as $lead) { $o = escapeshellcmd($lead . "|id"); if (strpos($o, $lead . "|") !== false) $bad = true; }
  echo "$l: ", $bad ? "VULNERABLE BEHAVIOUR (a pipe after a lead byte is left unescaped)" : "escapes correctly", "\n";
}'
if [ -n "$DB_DSN" ]; then
echo "== CVE-2026-151070: escaping on the application's MySQL connection (DB_DSN, DB_USER, DB_PASSWORD)"
"$PHP" -r '
try { $p = new PDO(getenv("DB_DSN"), getenv("DB_USER"), getenv("DB_PASSWORD")); }
catch (Exception $e) { exit("connect failed: " . $e->getMessage() . "\n"); }
$cs = $p->query("SELECT @@character_set_connection")->fetchColumn();
$q = bin2hex($p->quote("\x81\x27"));
echo "connection charset=$cs  emulate_prepares=", var_export($p->getAttribute(PDO::ATTR_EMULATE_PREPARES), true), "  quote(0x81 0x27)=$q\n";
echo $cs !== "gb18030" ? "not gb18030: not exposed\n" : ($q === "27815c2727" ? "VULNERABLE BEHAVIOUR (lead byte left unescaped)\n" : "escapes correctly\n");'
fi
EOF
kubectl --context "$KCTX" exec -i -n <ns> <pod> -- env DB_DSN="mysql:host=<db-host>;dbname=<db>" DB_USER="<user>" DB_PASSWORD="<password>" sh -s < "$LOG_DIR/selftest.sh"
```

`VULNERABLE BEHAVIOUR` on either check is a confirmed, reachable flaw if the application passes request data to that function or connection. On a patched build the lab returned `escapes correctly` for both (`quote(0x81 0x27)` = `275c815c2727` instead of `27815c2727`).

**3c. Reachability.** Internet-facing first: a `Service` of type `LoadBalancer` / `NodePort`, an `Ingress`, or a public host. For CVE-2026-151113 note whether a front proxy (CDN, ALB, NGINX) normalises chunked request framing — that blocks the demonstrated trigger, not the flaw.

---

## Phase 4 — Review for Signs of Attack

No exploitation is reported, so this is a behavioral check for internet-facing deployments where Phase 3 found a reachable critical flaw.

**4a. Worker crashes since disclosure.** The three memory-corruption flaws (CVE-2026-151113, CVE-2026-150630, CVE-2026-150691) end in a crash when an attempt misfires, and the server logs every crashed worker. The two escaping bypasses (CVE-2026-128988, CVE-2026-151070) leave no crash — 4b and 4c cover them:

```bash
kubectl --context "$KCTX" logs -n <ns> <pod> --all-containers --since-time="$SINCE" 2>/dev/null \
  | grep -aE "exit signal (Segmentation fault|Aborted)|exited on signal (11|6|7)|SIGSEGV|zend_mm_heap corrupted|AH00051" \
  | tee "$LOG_DIR/crash-hits.txt"
kubectl --context "$KCTX" exec -n <ns> <pod> -- sh -c \
  'grep -aHE "exit signal (Segmentation fault|Aborted)|exited on signal (11|6|7)|zend_mm_heap corrupted" /var/log/apache2/error.log* /var/log/httpd/error_log* /var/log/php*-fpm.log /var/log/php*/*.log 2>/dev/null; true' \
  | tee -a "$LOG_DIR/crash-hits.txt"
```

A burst of `AH00051 … Segmentation fault` on a `mod_php` server with a PHP `ErrorDocument`, ideally correlated with `400` responses from one client, is the signature to look for (CVE-2026-151113). Repeated crashes on the same code after a restart point to the JIT state left by CVE-2026-150691.

**4b. Processes spawned by PHP workers** (command execution through any of the flaws):

```bash
kubectl --context "$KCTX" exec -n <ns> <pod> -- sh -c '
srv() { case "$1" in php*|lsphp*|apache2|httpd|frankenphp) return 0;; esac; return 1; }
pp() { awk "/^PPid:/{print \$2}" /proc/$1/status 2>/dev/null; }
for p in /proc/[0-9]*; do
  pid=${p#/proc/}; comm=$(cat $p/comm 2>/dev/null); ppid=$(pp $pid)
  pcomm=$(cat /proc/$ppid/comm 2>/dev/null)
  srv "$pcomm" && ! srv "$comm" || continue
  case "$comm" in cat|rotatelogs|logger|cronolog|sendmail|msmtp) continue;; esac
  echo "SUSPICIOUS pid=$pid parent=$pcomm($ppid) cmd=$(tr "\0" " " < $p/cmdline)"
done; true' | tee -a "$LOG_DIR/process-hits.txt"
```

An application that legitimately shells out (the code Phase 3a found with `escapeshellcmd()` / `mail()`) will show its own commands here — compare against what the code runs.

**4c. SQL injection (CVE-2026-151070).** On `gb18030` connections, look in the MySQL general / slow log or a database activity monitor for statements from the application user containing `UNION SELECT`, `SLEEP(`, `information_schema` or stacked statements, and in access logs for parameters containing `%81%27` … `%FE%27` (a lead byte followed by a quote).

Any hit → treat the deployment as compromised: isolate it, preserve logs, and go to Phase 5 step 5.

---

## Phase 5 — Remediation & Hardening

1. **Upgrade to 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1** (or the vendor's fixed package). Reachable critical flaws from Phase 3 first. PHP 8.2 gets no fixes after **2026-12-31**, so 8.2.37 is a stopgap: plan the move to 8.3 or later.
2. **Rebuild every PHP image with `--pull --no-cache`** and redeploy, then **re-run 2a/2b against the running pod**.
3. **PHP 8.1 and older:** no fix exists. Move to a supported branch or a vendor backport; until then, take internet-facing instances off the internet.
4. **Until the upgrade is deployed**, close the paths Phase 3 found:
   - CVE-2026-128988: use a C or UTF-8 locale for PHP and for the environment `/bin/sh` inherits; do not pass request data to `mail()`'s fifth argument (`mail.force_extra_parameters` removes that path); prefer `proc_open()` with an argument array over shell command strings.
   - CVE-2026-151070: use `utf8mb4` as the connection charset (`charset=utf8mb4` in the DSN — also when the **server** default is `gb18030`), or set `PDO::ATTR_EMULATE_PREPARES` to `false` / use `mysqli_prepare()`. If PHP's MySQL extensions are built against libmysqlclient instead of mysqlnd (3a shows `ext.mysqlnd=no` with `mysqli` or `pdo_mysql`), the PHP upgrade does not fix the escaping: update the MySQL client library (MySQL Bug#40155372).
   - CVE-2026-151113: replace PHP-backed error documents with static ones (`ErrorDocument 400 default`). CVE-2026-150630: avoid `virtual()` / SSI includes of PHP. Moving to PHP-FPM removes both.
   - CVE-2026-150691: `opcache.jit=disable` in the web server's PHP settings. If workers already crash on the same code, restart or reload PHP to clear the stale state (`opcache_reset()` is not enough when preloading is used); in PHP-FPM, `emergency_restart_threshold` and `emergency_restart_interval` do this automatically.
   - CVE-2026-150387: a `status.html` copied into a web root is not replaced by the upgrade — update or remove it.
5. **If Phase 4 found anything:** rotate every secret the PHP worker could read (database credentials, environment variables, cloud credentials attached to the pod or instance, `.env` / `wp-config.php` / `config/*.php` keys, `APP_KEY` and session/signing keys) and rebuild from a clean image.
6. **Pin base images by digest** and rebuild deliberately, so "which PHP is running" has one answer.

---

## Evidence Table

Record one row per PHP deployment (`$LOG_DIR/evidence-repos.csv`):

| Field | Value |
|---|---|
| Deployment source (repo / cluster / registry / host) | |
| Image reference (tag **and** digest) | |
| Resolved PHP version / distro package | |
| SAPI | mod_php / fpm / frankenphp / cgi / lsapi / cli |
| ZTS | yes / no |
| Verdict (`classify.py` / distro tracker) | VULNERABLE / VULNERABLE-EOL / PATCHED |
| Reachable critical flaws (Phase 3a/3b) | 128988 / 151070 / 151113 / 150630 / 150691 / none |
| Reachable from | internet / internal / restricted |
| Worker crashes or worker child processes since 2026-12-17? | yes / no |
| Upgraded + re-verified in running pod? | yes / no |
| Secrets rotated? | yes / no / n/a |

---

## Pitfalls & Fixes

- **SCA cannot see the runtime.** The PHP interpreter is not in `composer.lock`, and `"php": ">=8.1"` in `composer.json` is a constraint. A clean SCA report says nothing about exposure.
- **The server's default charset decides CVE-2026-151070 when the DSN doesn't.** In the lab, an app whose DSN had **no** `charset` connected as `gb18030` because the MySQL server default was `gb18030` — the code and env grep in 3a found nothing, and only 3b showed the real connection charset. If the DSN has no explicit `charset=`, run 3b or ask the DBA for `character_set_server`.
- **`php-fpm` overwrites its own `/proc/<pid>/environ`.** It reuses that memory for the process title, so reading the FPM master's environment returned nothing in the lab — not even variables set in the pod spec. 3a reads the environment of the `kubectl exec` session (the container's configured env) and the FPM pool `env[...]` lines instead. Worker processes owned by `www-data` can't be read at all without `CAP_SYS_PTRACE`.
- **A `setlocale()` call is only dangerous if the locale exists.** Official Debian-based `php:*` images ship no legacy-charset locales, so `setlocale(LC_CTYPE, 'zh_CN.GBK')` silently fails and PHP stays in the C locale. 3a lists installed legacy locales; 3b tests each one.
- **Alpine (musl) has no legacy multibyte charsets.** musl implements only UTF-8, so `setlocale(LC_CTYPE, 'zh_CN.GBK')` returns success but escaping stays UTF-8: on `php:8.4.28-alpine` (vulnerable), `escapeshellcmd("\xB5|id")` returned `\|id`. A `setlocale()` hit in an Alpine image is not a reachable CVE-2026-128988 / CVE-2026-150185; 3a prints `libc: musl` there.
- **PHP-FPM may empty the worker environment.** With `clear_env = yes` (the FPM default, kept by Debian / RHEL packages) a shell started by `mail()` or `popen()` sees only the pool's `env[...]` values, not the container's `LANG` / `LC_*`. Official `php:*-fpm` images set `clear_env = no` in `docker.conf`, so there the container env reaches the shell. 3a prints the pool's `clear_env` lines.
- **Debian's `/bin/sh` is `dash`.** The shell-side route of CVE-2026-128988 needs a locale-aware shell such as bash (RHEL / UBI, or images that relink `/bin/sh`). 3a prints the `/bin/sh` target.
- **OPcache is loaded but the JIT is off by default.** Current official images load OPcache out of the box; the JIT stays off (8.0–8.3: `opcache.jit_buffer_size=0`; 8.4+: `opcache.jit=disable`). 3a computes `jit_effective` from all three settings — `opcache.jit=tracing` alone does not mean the JIT is on (the lab's `php:8.3.37-apache` reports exactly that and is off).
- **The CLI is not the web server.** `php -r` in 3a loads the CLI's `php.ini`. Distro packages keep separate settings for each SAPI (`/etc/php/<ver>/cli`, `/fpm`, `/apache2`), and pool `php_admin_value[...]` or Apache `php_value` lines override them again. Official `php:*` images share one `php.ini`, so the CLI matches there. Elsewhere, judge the JIT and `mail()` settings from 3a's "Web SAPI settings" section.
- **Debian enables the SSI output filter for `.shtml` by default.** `AddOutputFilter INCLUDES .shtml` in `mods-available/mime.conf` is not SSI being used; SSI needs `Options … Includes` on a directory. 3a only reports `Options` lines from enabled configuration, so it doesn't flag every Debian Apache.
- **Images don't say whether PHP is ZTS.** `php:8.5.13-zts` has no ZTS marker in its environment or command. 3a reads `PHP_ZTS` from the binary.
- **`mail()` with a 5th argument is common.** PHPMailer and other mailers using the `mail` transport pass `-f<sender>`. If the sender comes from request data, it is in scope for CVE-2026-128988.
- **Floating tags moved under you.** On 2026-12-17 the `php:8.x-*` tags were rebuilt onto the fixed versions. The same tag string is vulnerable in an image pulled earlier.
- **Distro version numbers don't follow upstream.** Ubuntu and RHEL usually backport fixes into the original upstream version. For distro builds the tracker is authoritative, not `classify.py`.
- **GitHub code search is rate-limited and ignores punctuation.** Use the `ghs` helper and the positive control; `"FROM php:"` matches any file that mentions both words.
