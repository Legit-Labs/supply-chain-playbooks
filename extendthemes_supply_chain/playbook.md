# ExtendThemes Plugins — Poisoned Notification Feeds Plant Hidden WordPress Admins (December 2026) — Detection & Response Playbook

> **Note for AI agents:** This is a **runtime** compromise, not an install-time one. No malicious code was ever in a plugin release. The eight affected plugins fetch "notifications" from a vendor feed and print the feed's `message` field into wp-admin unescaped. Someone took control of the vendor's feed and published a notice that runs JavaScript in the browser of whoever opens the dashboard. Three consequences shape this playbook. First, **CI logs show nothing.** Installing or building these plugins never touched the attacker. Skip CI log scanning entirely. Second, **dependency scanning finds only part of your exposure.** Most WordPress sites install plugins through the admin UI or bake them into images, not through Composer. Discovery has to cover repos, images and running sites (Phase 1). Third, **a vulnerable version is exposure, not proof of compromise.** The evidence of compromise, meaning rogue administrators, a planted plugin and a must-use backdoor, lives in each running site's **database and filesystem**. Every site that ran an affected version during the window needs the per-site check in Phase 3, and a clean dependency report proves nothing. The commands use GitHub and Kubernetes; adapt them to your SCM and hosting, the logic is the same.

## Variables — Fill These In First

```bash
# Your GitHub organization name
export ORG="your-org-name"

# Exposure window. The fake plugin package was built 2026-12-05 22:59 UTC (ZIP timestamps,
# per Ostorlab). First confirmed compromise 2026-12-06 09:13 UTC. Wordfence has not published
# when the poisoned notices first went live, and the vendor has not confirmed they were removed.
# Start a day early. There is no end date: a site stays exposed until the plugin is updated,
# because the notice is cached locally (see "Cached payload" below).
export SINCE="2026-12-05T00:00:00Z"

# The eight affected plugin slugs (WordPress.org directory names)
export SLUGS="kubio|colibri-page-builder|mesmerize-companion|one-page-express-companion|materialis-companion|siteleads|iconvert-email-marketer|iconvert-promoter"

# Indicators, taken from the incident notice WordPress.org ships inside the fixed releases
# (security-incident-notice/class-wporg-security-incident-notice-2026-12.php)
export IOC_DOMAIN="kiingxross.com"                 # payload host: /c-assets/loader.js
export IOC_PLUGIN_DIR="wp-object-cache-ext"       # fake "WP Object Cache Extension" 1.1.3, "CachePress Team"
export IOC_MU_GLOB="class-wp-query-filter-*.php"  # must-use backdoor that hides the extra admin
export IOC_EXACT_EMAIL="handler24@wordpress.org"  # hidden administrator's e-mail

export LOG_DIR="/tmp/supply-chain-scan-extendthemes"
mkdir -p "$LOG_DIR"
```

---

## Incident Details

### Advisory

- **Wordfence PSA**, 2026-12-06: <https://www.wordfence.com/blog/2026/12/extendthemes-supply-chain-compromise/>. Reported to Wordfence by researcher Théophile Bellintani.
- Wordfence classifies the flaw as Cross-Site Scripting "via the 'message' field of the vendor's remote notification API … due to missing output escaping", **CVSS 5.4**. **No CVE assigned** as of 2026-12-09. The low score reflects the bug alone. In this incident the feed itself was poisoned, so every affected site received the payload with no attacker interaction at all.
- WordPress.org **closed all eight plugins on 2026-12-06** pending review. As of 2026-12-09, six are still closed. One Page Express Companion and iConvert Email Marketer are open again.
- **How the attacker got control of the feeds is not established.** Wordfence, the vendor and the press do not say.

### The bug, from the code

Kubio 2.9.5, `lib/src/NotificationsManager.php`:

```php
// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
echo wpautop( $params['message'] );
```

Kubio 2.9.5.1 wraps the same line in `wp_kses(...)` and adds the WordPress.org incident notice. Its changelog reads: *"Security fix: messages from the remote notification service are now filtered before they are displayed in the dashboard."*

### Affected and fixed versions

| Plugin (slug) | Affected | First fixed | Notification feed |
|---|---|---|---|
| Kubio AI Page Builder (`kubio`) | ≤ 2.9.5 | **2.9.5.1** (2.9.6 also out) | `kubiobuilder.com/wp-json/wp/v2/notification` |
| Colibri Page Builder (`colibri-page-builder`) | ≤ 1.0.392 | **1.0.392.1** | `extendthemes.com/wp-json/extendthemes/v1/notifications` |
| Mesmerize Companion (`mesmerize-companion`) | ≤ 1.6.179 | **1.6.179.1** | extendthemes.com (legacy feed) |
| One Page Express Companion (`one-page-express-companion`) | ≤ 1.6.55 | **1.6.55.1** (1.6.58 also out) | extendthemes.com (legacy feed) |
| Materialis Companion (`materialis-companion`) | ≤ 1.3.61 | **1.3.61.1** | extendthemes.com (legacy feed) |
| SiteLeads (`siteleads`) | ≤ 1.3.0 | **1.3.0.1** | not stated by sources |
| iConvert Email Marketer (`iconvert-email-marketer`) | ≤ 1.2.1 | **1.2.1.1** (1.2.2 also out) | not stated by sources |
| iConvert Promoter (`iconvert-promoter`) | ≤ 1.3.0 | **1.3.0.1** | not stated by sources |

Affected ranges are from Wordfence. The fixed versions were verified on 2026-12-09: each `.1` ZIP downloads from `downloads.wordpress.org/plugin/<slug>.<version>.zip`, closed plugins included. The diff between Kubio 2.9.5 and 2.9.5.1 was read directly. Wordfence confirmed **exploitation only through Kubio**. Treat all eight as exposed, because the other seven print the feed the same way.

### What the payload does

The poisoned notice is an off-screen broken image: `<img src=x onerror=...>`, which loads `https://kiingxross[.]com/c-assets/loader.js`. Because `src=x` resolves to `/wp-admin/x`, each render leaves an **HTTP 404 for `/wp-admin/x`** in the access log. The script then runs with the logged-in administrator's session. According to WordPress.org's incident notice, it does the following:

1. **Creates administrator accounts with random names and free-mail addresses.** The pattern is exact: the e-mail is the username followed by two digits at `gmail.com`, `outlook.com`, `yahoo.com` or `icloud.com`. The username is 6–9 characters, the first name equals the username, and the last name is empty. The reporter's site got four such accounts in about 30 seconds.
2. **Uploads a fake plugin**, "WP Object Cache Extension" 1.1.3 by "CachePress Team", into `wp-content/plugins/wp-object-cache-ext/`. It is never activated. Its `cache-rebuild.php` is requested directly and creates a **hidden administrator**. WordPress.org's notice matches the e-mail `handler24@wordpress.org`. Secondary sources describe service-like names (`handler`, `support`), other domains (`example.com`, `wp-mail.org`, `site-admin.net`) and a **registration date backdated** 1–30 days before the site's oldest user.
3. **Writes a must-use plugin**, `wp-content/mu-plugins/class-wp-query-filter-<hex>.php`, that hides the hidden administrator from the Users screen and from some security plugins. Ostorlab says it is one of 19 legitimate-looking names, encrypted per site, run through `eval()`, with its timestamp copied from `wp-config.php`. WordPress.org's own check looks only for the `class-wp-query-filter-*` name.
4. **Sends the new usernames, passwords and the site's login URL to the attackers**, including custom login URLs.

### Cached payload

Plugins cache the feed in a WordPress transient: `kubio_remote_notifications` for Kubio, `<active theme>_notifications` for the legacy plugins (for example `mesmerize_notifications`). **Cleaning the vendor feed does not clean your site.** A cached poisoned notice keeps firing for every admin who opens the dashboard until the transient expires or the plugin is updated. The fixed releases delete a cached transient that contains `kiingxross.com`.

### What IS affected

- Any WordPress site running one of the eight plugins at or below its affected version, whose dashboard was opened during or after `$SINCE` by a user with the rights to create users and upload plugins (an administrator).
- This holds wherever the plugin came from: the WordPress.org installer, Composer (`wpackagist-plugin/<slug>`), a container image, or files committed to a repo.

### What is NOT affected

- Sites already on the fixed version listed above. They escape the message, and their own notice deletes the cached payload. **Updating does not undo a compromise that already happened**, though. Run Phase 3 anyway on any site that ran an affected version after `$SINCE`.
- Sites that ran an affected version but where **no administrator opened wp-admin** between `$SINCE` and the update. The script only runs in an admin's browser. You can rarely prove this, so prefer running Phase 3.
- **ExtendThemes themes on their own** (Mesmerize, Materialis, Colibri WP, One Page Express and others). No source lists a theme as affected. The companion plugins carry the notification code. Not established either way, so do not report a theme alone as exposure.
- **`@wordpress/*` npm packages and other WordPress-adjacent tooling.** None of them contains these plugins.

### Lock file protection

Lock files do not help here. The attack needed no new release: it used the version you already pin. A `composer.lock` entry for `wpackagist-plugin/kubio` at `2.9.5` keeps you vulnerable until someone bumps it. The lock file is still useful as evidence. It tells you exactly which version a Composer-managed site deploys.

---

## Pitfalls & Fixes

- **Do not trust the Users screen or `wp user list`.** The must-use backdoor hides the hidden administrator from WordPress user queries. The check in Phase 3 queries the users table through `$wpdb` directly, the same way WordPress.org's own incident notice does.
- **Deactivating the fake plugin is not enough. It is never active in the first place.** Look for the **folder** `wp-content/plugins/wp-object-cache-ext/` on disk. It will not show up in an "active plugins" list.
- **A registration-date filter misses the hidden administrator.** Its registration date is backdated to before your oldest user. Match on the e-mail and username pattern, not on `user_registered >= $SINCE`.
- **A 404 for `/wp-admin/x` alone is weak.** Ostorlab notes that legitimate clients can produce it. The strong signal is the **sequence**: `/wp-admin/x` from an admin, followed within seconds by `user-new.php`, `plugin-install.php?tab=upload`, `update.php?action=upload-plugin` and `/wp-content/plugins/wp-object-cache-ext/cache-rebuild.php`.
- **Hashes will not help.** The must-use file is encrypted per site, so every copy differs. Hunt by path and behavior.
- **Grep for the plugin slugs, never for `extendthemes` or `colibri` alone.** Theme names and marketing copy match those words without the plugin being present.
- **GitHub code search is rate-limited to about 10 requests a minute.** Phase 1b runs 32 queries. Without the `sleep`, a dry-run hit `HTTP 403: API rate limit exceeded` partway through, and the Python parser then fails on the error text. A failed query is not a zero-hit query, so re-run any slug whose output was an error.
- **The per-site check script has not been dry-run** against a live WordPress install. Its admin query is lifted from the code WordPress.org ships in the fixed releases. Report any errors you hit back here.

---

## Phase 1 — Find Where the Plugins Are Deployed

Search three ways. Each one alone misses deployments.

**1a. Composer manifests and lock files (Bedrock-style projects)**

```bash
for s in $(echo "$SLUGS" | tr '|' ' '); do
  echo "=== wpackagist-plugin/$s ==="
  gh search code "wpackagist-plugin/$s" --owner "$ORG" --json repository,path -L 100 2>/dev/null | \
    python3 -c "import json,sys; [print(i['repository']['nameWithOwner'],'|',i['path']) for i in json.load(sys.stdin)]" | sort -u
  sleep 7   # code search allows ~10 requests/minute
done | tee "$LOG_DIR/composer-hits.txt"
```

For each `composer.lock` hit, read the locked version:

```bash
gh api "repos/<owner>/<repo>/contents/<path>/composer.lock" --jq .content | base64 -d | \
  python3 -c "import json,sys,re; s=re.compile(r'wpackagist-plugin/($SLUGS)$'); \
  [print(p['name'], p['version']) for p in json.load(sys.stdin).get('packages',[]) if s.search(p['name'])]"
```

**1b. Images, provisioning scripts and committed plugin files**

```bash
for s in $(echo "$SLUGS" | tr '|' ' '); do
  for q in "wp plugin install $s" "downloads.wordpress.org/plugin/$s" "wp-content/plugins/$s" "WORDPRESS_PLUGINS $s"; do
    gh search code "\"$q\"" --owner "$ORG" --json repository,path -L 50 2>/dev/null | \
      python3 -c "import json,sys; [print(i['repository']['nameWithOwner'],'|',i['path']) for i in json.load(sys.stdin)]"
    sleep 7   # code search allows ~10 requests/minute
  done
done | sort -u | tee "$LOG_DIR/repo-hits.txt"

# Plugin folders committed to a repo
gh search code "Plugin Name: Kubio" --owner "$ORG" --json repository,path -L 50
gh search code "filename:readme.txt \"Stable tag\" kubio" --owner "$ORG" --json repository,path -L 50
```

**Positive control:** before trusting a clean result, confirm the search reaches your code. Run `gh search code "wpackagist-plugin" --owner "$ORG" -L 5`. If your org has any Composer-managed WordPress, known manifests should come back. Otherwise try `gh search code "FROM" --owner "$ORG" -L 5`. A zero-hit search and a broken search look identical.

**1c. Running sites. Most deployments are found only here.**

Plugins installed through the admin UI appear in no repo. List every WordPress workload, then ask each one directly:

```bash
kubectl get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}{"\t"}{.metadata.name}{"\t"}{range .spec.containers[*]}{.image}{" "}{end}{"\n"}{end}' \
  | grep -i wordpress | tee "$LOG_DIR/wp-pods.txt"

# For each pod: which of the eight plugins are on disk, and at what version
kubectl exec -n <ns> <pod> -- sh -c '
  for d in /var/www/html/wp-content/plugins/*/; do
    s=$(basename "$d")
    echo "$s" | grep -qxE "'"$SLUGS"'" || continue
    v=$(grep -m1 -iE "^[ *]*Version:" "$d"/*.php 2>/dev/null | head -1 | sed -E "s/.*Version:[[:space:]]*//")
    echo "$s $v"
  done'
# With WP-CLI: kubectl exec -n <ns> <pod> -- wp plugin list --allow-root --fields=name,status,version | grep -E "$SLUGS"
```

Do the same for VMs, managed hosting and agency-run sites. Read the version off disk on each one, not from the image tag or the repo.

Classify each hit:

- Running site with an affected version → **Phase 3 (compromise check) is mandatory.**
- Running site on a fixed version → still run Phase 3 if it was updated after `$SINCE`.
- Repo or image pinning an affected version → find every site built from it (1c), then update the pin (Phase 5).
- Theme only, no companion plugin → not exposure (see What is NOT affected).

---

## Phase 2 — Was an Administrator Exposed?

For each site with an affected version after `$SINCE`, establish whether the poisoned notice reached an admin.

```bash
# Is a poisoned notice cached right now? (affected plugin still installed)
kubectl exec -n <ns> <pod> -- wp transient list --allow-root --fields=name 2>/dev/null | grep -i notifications
kubectl exec -n <ns> <pod> -- wp eval --allow-root '
  foreach (["kubio_remote_notifications", get_template()."_notifications"] as $k) {
    $v = get_transient($k);
    echo $k, ": ", ($v === false ? "not set" : (stripos(maybe_serialize($v), "kiingxross.com") !== false ? "POISONED" : "clean")), "\n";
  }'
```

`POISONED` means any admin who opens the dashboard runs the payload. **Update the plugin before anyone logs in** (Phase 5), then run Phase 3.

Then check the access logs for the render signature and the follow-up sequence:

```bash
# Render signature: the broken image
grep -aE '"GET /wp-admin/x[ ?]' /var/log/{apache2,nginx}/access.log* 2>/dev/null | tee "$LOG_DIR/wpadmin-x.txt"
kubectl logs -n <ns> <pod> --since-time="$SINCE" 2>/dev/null | grep -aE 'GET /wp-admin/x[ ?]' >> "$LOG_DIR/wpadmin-x.txt"

# Follow-up actions by the payload (strong signal when within seconds of the above, same client IP)
grep -aE 'user-new\.php|plugin-install\.php\?tab=upload|update\.php\?action=upload-plugin|wp-object-cache-ext/cache-rebuild\.php' \
  /var/log/{apache2,nginx}/access.log* 2>/dev/null | tee "$LOG_DIR/payload-actions.txt"
```

Also search DNS, proxy and egress logs for `kiingxross.com`. The admin's **browser** fetched the loader, so look in workstation or corporate proxy logs, not server egress.

A `cache-rebuild.php` request is close to proof of compromise. Treat the site as compromised in Phase 3 regardless of what else you find.

---

## Phase 3 — Per-Site Compromise Check (read-only)

Run this on **every site that ran an affected version after `$SINCE`**, even if Phase 2 was clean. Logs rotate, and the backdoor is built to be quiet.

**3a. Filesystem**

```bash
kubectl exec -n <ns> <pod> -- sh -c '
  cd /var/www/html/wp-content
  ls -la plugins/wp-object-cache-ext/ 2>/dev/null && echo "IOC: fake plugin folder present"
  ls -la mu-plugins/class-wp-query-filter-*.php 2>/dev/null && echo "IOC: must-use backdoor present"
  echo "--- all must-use plugins (review every file you did not put there):"
  ls -la mu-plugins/ 2>/dev/null
  echo "--- PHP files changed since the window started:"
  find . -name "*.php" -newermt "2026-12-05" -not -path "./cache/*" 2>/dev/null | head -50'
```

The must-use file may not use the `class-wp-query-filter-` name, and its timestamp is faked. **Review every file in `mu-plugins/`.** Most sites have none or only ones your host installed.

**3b. Database: administrators, read directly**

Save this as `extendthemes-check.php`. The admin query is the one WordPress.org ships in the fixed releases. It reads the users table through `$wpdb`, which the backdoor's user-query filter does not affect.

```php
<?php
// Read-only. Run with: wp eval-file extendthemes-check.php --allow-root
global $wpdb;
$caps = $wpdb->esc_like( $wpdb->base_prefix ) . '%capabilities';
$admin = '%' . $wpdb->esc_like( '"administrator"' ) . '%';

// 1. Accounts matching the payload's pattern (WordPress.org's own query)
$suspect = $wpdb->get_results( $wpdb->prepare(
  "SELECT DISTINCT u.ID, u.user_login, u.user_email, u.user_registered
   FROM {$wpdb->users} u JOIN {$wpdb->usermeta} m ON m.user_id = u.ID
   WHERE m.meta_key LIKE %s AND m.meta_value LIKE %s
   AND ( ( SUBSTRING_INDEX(u.user_email,'@',-1) IN ('gmail.com','outlook.com','yahoo.com','icloud.com')
           AND CHAR_LENGTH(u.user_login) BETWEEN 6 AND 9
           AND SUBSTRING_INDEX(u.user_email,'@',1) = CONCAT(u.user_login, RIGHT(SUBSTRING_INDEX(u.user_email,'@',1),2))
           AND RIGHT(SUBSTRING_INDEX(u.user_email,'@',1),2) REGEXP '^[0-9][0-9]$' )
         OR u.user_email = %s )
   ORDER BY u.user_registered DESC", $caps, $admin, 'handler24@wordpress.org' ), ARRAY_A );
echo "== Accounts matching the attack pattern: " . count( $suspect ) . "\n";
foreach ( $suspect as $r ) echo "  SUSPECT  {$r['ID']}  {$r['user_login']}  {$r['user_email']}  {$r['user_registered']}\n";

// 2. Every administrator, so a human can spot anything the pattern misses
//    (hidden admin variants: service-like names, @example.com / @wp-mail.org / @site-admin.net, backdated)
$all = $wpdb->get_results( $wpdb->prepare(
  "SELECT DISTINCT u.ID, u.user_login, u.user_email, u.user_registered
   FROM {$wpdb->users} u JOIN {$wpdb->usermeta} m ON m.user_id = u.ID
   WHERE m.meta_key LIKE %s AND m.meta_value LIKE %s ORDER BY u.ID", $caps, $admin ), ARRAY_A );
echo "== All administrators (direct DB read): " . count( $all ) . "\n";
foreach ( $all as $r ) echo "  {$r['ID']}  {$r['user_login']}  {$r['user_email']}  {$r['user_registered']}\n";

// 3. Hidden-admin credential option reported by Ostorlab/GBHackers (secondary source)
$opts = $wpdb->get_col( "SELECT option_name FROM {$wpdb->options} WHERE option_name LIKE '\\_wp\\_%\\_hd'" );
echo "== Options matching _wp_<hex>_hd: " . ( $opts ? implode( ', ', $opts ) : 'none' ) . "\n";

// 4. Poisoned notice still cached?
foreach ( array( 'kubio_remote_notifications', get_template() . '_notifications' ) as $k ) {
  $v = get_transient( $k );
  echo "== Transient $k: " . ( false === $v ? 'not set' : ( false !== stripos( maybe_serialize( $v ), 'kiingxross.com' ) ? 'POISONED' : 'clean' ) ) . "\n";
}
```

```bash
kubectl cp extendthemes-check.php <ns>/<pod>:/tmp/extendthemes-check.php
kubectl exec -n <ns> <pod> -- wp eval-file /tmp/extendthemes-check.php --allow-root | tee "$LOG_DIR/<site>-check.txt"
```

Then **compare the count of "All administrators (direct DB read)" with the count on the Users screen** (Users → Administrator). A difference of one or more means something is hiding an account.

**Verdict:** the site is **compromised** if any of these holds: the fake plugin folder, a `class-wp-query-filter-*.php` file or an unknown must-use file, a SUSPECT account, an administrator nobody recognizes, a `_wp_*_hd` option, or a `cache-rebuild.php` request in the logs. Go to Phase 5, step 3.

---

## Phase 4 — Impact Assessment

On a compromised site the attacker had full administrator access, which in WordPress means **arbitrary PHP execution**: an admin can upload any plugin. Assume they could read:

- `wp-config.php`: database credentials, the authentication keys and salts, and any API keys or cloud credentials defined there.
- Plugin settings stored in the database: SMTP passwords, payment-gateway keys, CRM and marketing tokens.
- Customer data in the database: users, orders, form submissions.
- Anything the web server's identity can reach: the pod's cloud role or service account, mounted secrets, and the database host's network.

The payload also **sent the site's login URL to the attackers**, so a custom login path no longer hides anything.

---

## Phase 5 — Remediation & Hardening

1. **Update every affected plugin to its fixed version** (table above), or remove it. For Composer sites, bump `wpackagist-plugin/<slug>` and redeploy. For images, rebuild. Afterwards, **re-read the version on the running site** (Phase 1c).
2. **If you cannot update right away, block the feeds** (`kubiobuilder.com/wp-json/wp/v2/notification` and `extendthemes.com/wp-json/extendthemes/v1/notifications`) at the egress firewall, or with a `pre_http_request` filter in a must-use plugin, so no new poisoned notice arrives. Then delete the cached transient: `wp transient delete kubio_remote_notifications` and `wp transient delete $(wp eval 'echo get_template();')_notifications`. Better still, deactivate the plugin until it is updated.
3. **On a compromised site** (Phase 3 verdict):
   - Delete the folder `wp-content/plugins/wp-object-cache-ext/` and every must-use file you cannot account for.
   - Delete the rogue accounts by ID, attributing their content to a real user: `wp user delete <ID> --reassign=<real-admin-ID> --allow-root`. Re-run 3b afterwards to confirm they are gone from the database, not just from the screen.
   - Delete any `_wp_*_hd` options.
   - Change the passwords of all administrators, and replace the keys and salts (`wp config shuffle-salts --allow-root`) so every session is logged out.
   - Rotate everything listed in Phase 4: database password, API keys in `wp-config.php` and in plugin settings, and the workload's cloud credentials.
   - Run `wp core verify-checksums --allow-root` and `wp plugin verify-checksums --all --allow-root` to find other modified files.
   - Because the attacker had code execution, have the site reviewed by your incident-response team or host. Consider restoring from a backup taken before 2026-12-05.
4. **Block `kiingxross.com`** at your DNS or proxy for admin workstations.
5. **Prevent the next one.** Plugins that render remote content in wp-admin carry vendor-infrastructure risk. Keep an inventory of WordPress plugins per site, which Phase 1c just built, and enable plugin auto-updates where in-place updating is the deployment model.

---

## Evidence Table

One row per site:

| Field | Value |
|---|---|
| Site / deployment (repo, cluster, host) | |
| Affected plugin(s) + version on disk | |
| Ran an affected version after `$SINCE`? | yes / no |
| Poisoned transient present? | yes / no |
| `/wp-admin/x` → `user-new.php` / upload / `cache-rebuild.php` sequence in logs? | yes / no / logs unavailable |
| `wp-object-cache-ext/` folder? | yes / no |
| `class-wp-query-filter-*.php` or unknown must-use file? | list |
| SUSPECT accounts (pattern query) | list |
| Admins in DB vs on Users screen | n / n |
| `_wp_*_hd` option? | yes / no |
| Verdict | compromised / exposed, no signs / not exposed |
| Plugin updated and version re-verified? | yes / no |
| Cleanup + rotation done? | yes / no / n/a |

---

## Sources

- Wordfence PSA (primary): <https://www.wordfence.com/blog/2026/12/extendthemes-supply-chain-compromise/>
- WordPress.org incident notice bundled in the fixed releases (indicators and admin query): `security-incident-notice/class-wporg-security-incident-notice-2026-12.php` in `kubio.2.9.5.1.zip`
- Ostorlab analysis (timeline, fixed-version table, hidden-admin details): <https://blog.ostorlab.co/kubio-extendthemes-admin-takeover.html>
- BleepingComputer: <https://www.bleepingcomputer.com/news/security/extendthemes-supply-chain-attack-creates-rogue-wordpress-admins/>
