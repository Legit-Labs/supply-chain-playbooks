# HashiCorp CI Compromise and HCP Terraform Unauthorized Access (HCSEC-2026-64, December 2026) — Investigation Playbook

> **What this playbook is for.** On 5 Dec 2026 attackers used two hijacked HashiCorp bot accounts to steal CI secrets from HashiCorp's own GitHub repositories. HashiCorp has since **verified its published releases as authentic** and found **no evidence its Signore1 release-signing key was compromised** — so this is not (as of 11 Dec) a "malicious release" incident. On 9 Dec HashiCorp disclosed **unauthorized access within HCP Terraform** (formerly Terraform Cloud, `app.terraform.io`) and **suspended the service**. That is the customer-side risk this playbook covers: HCP Terraform holds cloud credentials, Terraform state and VCS tokens for the organizations that use it.

> **⚠️ Only a subset of HCP Terraform customers is impacted.** On 11 Dec HashiCorp said: "A small subset of customers have been impacted, and we have notified those customers directly." It has not said what was accessed or asked customers to rotate their own secrets. So this playbook branches after Phase 1: **notified (or unable to confirm)** → rotate and hunt (Phases 2–4); **not notified** → supply-chain hygiene (Phase 5) and keep watching [HCSEC-2026-64](https://discuss.hashicorp.com/t/hcsec-2026-64-security-update-regarding-hashicorp-ci-systems/78844).

> **Dry-run 2026-12-12:** Phase 1 against `hashicorp-education` (HashiCorp's tutorial org: 38 true-positive hits for `app.terraform.io`, the `tfe` provider and CI token use; the `cloud {}` query fixed after it returned 0) and against an org without HCP Terraform (clean). Phases 2–4 were not exercised: the HCP Terraform API was unreachable during the suspension.

> **⚠️ The HCP Terraform API may be unavailable.** While the service is suspended, `app.terraform.io` does not respond (verified 11 Dec 2026). Phases 1, 3b and 4 work without it; the workspace-level inventory in Phase 2 needs it back.

---

## Variables — Fill These In First

```bash
export ORG="your-github-org"
export OUT="/tmp/hcp-terraform-investigation"; mkdir -p "$OUT"

# HashiCorp identified the activity on 5 Dec; its release-signing review covered 4–8 Dec.
# HashiCorp has not published when the HCP Terraform access began — start the review window early.
export SINCE="2026-11-20T00:00:00Z"

# IOCs, verbatim from HCSEC-2026-64 (7 Dec 2026)
export IOC_IPS='154\.192\.25\.245|32\.197\.127\.15|84\.75\.40\.249'
export IOC_DOMAINS='euploading\.com|app\.lhr\.life'
```

---

## Incident Details

| Date (UTC) | Event (HCSEC-2026-64 unless noted) |
|---|---|
| 5 Dec | HashiCorp identifies malicious activity in its CI. Bot accounts `hc-github-team-secure-vault-core` and `hashibot-web` push branches with workflows / Go tests that exfiltrate CI secrets from repos including Vault, Packer and the AWS, Azure and Google Terraform providers (researcher reports via BleepingComputer, SecurityWeek, CyberScoop) |
| 7 Dec 18:51 | Bulletin published: restrictions on new releases, credential rotation underway, IOCs, guidance to pin with lock files and avoid automated upgrades |
| 8 Dec 21:49 | Signore1 signing key: no evidence of compromise or exfiltration. No unauthorized release signing 4–8 Dec. Reviewed Vault binaries intact |
| 9 Dec 16:13 | Releases of Vault, Terraform, Packer, Boundary, Consul, Nomad and the HashiCorp-maintained AWS/Azure/GCP providers verified authentic. **Unauthorized access within HCP Terraform identified; HCP Terraform services suspended** |
| 11 Dec 18:25 | "A small subset of customers have been impacted, and we have notified those customers directly." HCP Terraform still suspended for "security hardening" before restoration; no timeline |

### What IS affected (potentially)

- Organizations using **HCP Terraform** (`app.terraform.io`): workspace variables and variable sets (cloud credentials, API tokens), Terraform **state** (which often holds plaintext secrets: database passwords, generated keys, connection strings), VCS connections (GitHub / GitLab / Bitbucket OAuth or GitHub App), run history and logs, agent pool tokens, team / organization API tokens.

### What is NOT affected (per HashiCorp)

- Self-managed Terraform, Vault, Packer, Boundary, Consul and Nomad, and "Terraform Self Hosted" (Terraform Enterprise is not named explicitly; HashiCorp's wording is "Terraform Self Hosted customers are not impacted").
- Releases on `releases.hashicorp.com` and the HashiCorp-maintained AWS, Azure and GCP providers (verified authentic). Third-party providers are out of HashiCorp's scope.
- **Not stated:** HCP Vault, HCP Packer, HCP Consul.

---

## Phase 1: Find HCP Terraform Usage Across the Org

A repo uses HCP Terraform if its Terraform code points state or runs at `app.terraform.io`, or its CI authenticates to it.

```bash
# Code search is rate-limited (~10 queries/min): pace and fail loudly, never silently
s() { sleep 7; out=$(gh search code "$1" --owner "$ORG" "${@:2}" --json repository,path -L 100 2>&1) || { echo "ERROR (retry): $out" | head -c 200; echo; return; }
  echo "$out" | python3 -c "import json,sys; [print(i['repository']['nameWithOwner'],'|',i['path']) for i in json.load(sys.stdin)]" | sort -u; }
{
  echo "=== Terraform code pointing at HCP Terraform ==="
  s "app.terraform.io" --extension tf
  s "app.terraform.io" --extension hcl
  echo "=== cloud {} blocks (hostname defaults to app.terraform.io when omitted) — confirm by reading the block ==="
  s "workspaces" --extension tf      # single word: multi-word queries are matched as an exact phrase
  echo "=== tfe provider (manages HCP Terraform / TFE itself) ==="
  s "hashicorp/tfe" --extension tf
  echo "=== CI authenticating to HCP Terraform ==="
  for q in TF_API_TOKEN TF_TOKEN_app_terraform_io cli_config_credentials_token tfc-workflows-github TFE_TOKEN; do
    s "$q" --extension yml; s "$q" --extension yaml
  done
  echo "=== CLI credential files committed by mistake ==="
  s "app.terraform.io" --filename .terraformrc
  s "app.terraform.io" --filename credentials.tfrc.json
} | tee "$OUT/phase1-usage.txt"
```

**Classify each hit:**

| Evidence | Meaning |
|---|---|
| `cloud { organization = "…" }` with no `hostname`, or `hostname = "app.terraform.io"` | **HCP Terraform** — in scope |
| `backend "remote" { hostname = "app.terraform.io" … }` | **HCP Terraform** — in scope |
| `cloud` / `backend "remote"` with any other hostname | Terraform Enterprise (self-hosted) — not impacted per HashiCorp |
| `TF_API_TOKEN` / `TF_TOKEN_app_terraform_io` / `cli_config_credentials_token` in a workflow | CI authenticates to HCP Terraform — the token is in scope |
| `hashicorp/setup-terraform` **without** a credentials token | Just installs the CLI — not evidence of HCP Terraform |
| A committed `.terraformrc` / `credentials.tfrc.json` with a token | Treat the token as exposed regardless of this incident; rotate |

**1b. CI secrets that point to HCP Terraform** (names only, no values):

```bash
gh api "orgs/$ORG/actions/secrets" --paginate --jq '.secrets[].name' | grep -Ei 'TF_API|TF_TOKEN|TFC|TFE|TERRAFORM_CLOUD|HCP' | tee "$OUT/org-secrets.txt"
for r in $(gh repo list "$ORG" --limit 1000 --json nameWithOwner --jq '.[].nameWithOwner'); do
  gh api "repos/$r/actions/secrets" --jq '.secrets[].name' 2>/dev/null | grep -Ei 'TF_API|TF_TOKEN|TFC|TFE|TERRAFORM_CLOUD|HCP' | sed "s|^|$r |"
done | tee "$OUT/repo-secrets.txt"
```

> **Positive control:** confirm `gh search code "provider" --owner "$ORG" --extension tf` returns hits before trusting an empty result.

From Phase 1, list every **HCP Terraform organization and workspace name** (from `organization =` / `workspaces { name | tags }`).

### Decision point: were you notified?

HashiCorp notified the impacted customers directly. For each HCP Terraform organization found above, ask its owners and check the mailboxes of the organization's owners / billing and security contacts for a notification from HashiCorp since 9 Dec 2026.

| Result | Next |
|---|---|
| **Notified** | Phases 2–4 for the organizations named in the notice, then Phase 5 |
| **Can't confirm** (owner left, shared mailbox not monitored, many orgs) | Treat as notified: Phases 2–4, then Phase 5 |
| **Not notified, confirmed** | Phase 5 only; re-check HCSEC-2026-64 for updates |

---

## Phase 2: Inventory What HCP Terraform Holds (when the service is back)

```bash
export TFE_TOKEN="<an organization or team token with read access>"   # rotate it afterwards (Phase 3)
export TFC_ORG="<hcp terraform organization>"
api() { curl -sf -H "Authorization: Bearer $TFE_TOKEN" -H "Content-Type: application/vnd.api+json" "https://app.terraform.io/api/v2/$1"; }

api "organizations/$TFC_ORG/workspaces?page%5Bsize%5D=100" | jq -r '.data[] | [.id, .attributes.name] | @tsv' > "$OUT/workspaces.tsv"
# Variables per workspace — names and the sensitive flag (values of sensitive vars are never returned)
while IFS=$'\t' read -r id name; do
  api "workspaces/$id/vars" | jq -r --arg w "$name" '.data[] | [$w, .attributes.key, .attributes.category, (.attributes.sensitive|tostring)] | @tsv'
done < "$OUT/workspaces.tsv" > "$OUT/workspace-vars.tsv"
api "organizations/$TFC_ORG/varsets" | jq -r '.data[] | .attributes.name' > "$OUT/varsets.txt"
api "organizations/$TFC_ORG/oauth-clients" | jq -r '.data[] | [.attributes."service-provider", .attributes."http-url"] | @tsv' > "$OUT/vcs-connections.tsv"
api "organizations/$TFC_ORG/agent-pools" | jq -r '.data[] | .attributes.name' > "$OUT/agent-pools.txt"
```

Also check whether each workspace uses **dynamic provider credentials** (OIDC: `TFC_AWS_PROVIDER_AUTH`, `TFC_GCP_PROVIDER_AUTH`, `TFC_AZURE_PROVIDER_AUTH`). Those hold no long-lived cloud keys — review the cloud-side trust policy instead of rotating a key.

---

## Phase 3: Rotate (notified or unconfirmed organizations), in order

**3a. Cloud credentials stored in workspace variables or variable sets** — AWS access keys, Azure service-principal secrets, GCP service-account JSON keys. Create new credentials, update them once HCP Terraform is back, then **revoke the old ones at the cloud provider** (that part works today, while the service is down).

**3b. Secrets that live in Terraform state.** Rotate values that state stores in plaintext — database master passwords, generated keys (`tls_private_key`, `random_password` outputs), connection strings. Your own records or a local `terraform show -json` of a recent state copy tell you which.

**3c. HCP Terraform tokens:** user, team and organization API tokens; the `TF_API_TOKEN`-style CI secrets from Phase 1b; agent pool tokens; run-task HMAC keys.

**3d. VCS connections:** revoke and reconnect the HCP Terraform OAuth app / GitHub App (GitHub: org settings → Third-party access / GitHub Apps); review what it could reach.

**3e. Other secrets in variables:** API tokens for SaaS providers (Datadog, Cloudflare, PagerDuty…) used by Terraform providers.

---

## Phase 4: Hunt for Misuse

```bash
# 4a. CI logs from the window: any contact with the IOCs
gh run list -R "<repo>" --created "$SINCE..$(date -u +%Y-%m-%dT%H:%M:%SZ)" --json databaseId --jq '.[].databaseId'   # per repo from Phase 1, then:
grep -rEn "$IOC_IPS|$IOC_DOMAINS" "$OUT/logs" 2>/dev/null
```

- **Cloud audit logs** (CloudTrail, Azure Activity Log, GCP Audit Logs) from `$SINCE`: API calls by the identities whose credentials sit in HCP Terraform, from source IPs **outside** HCP Terraform's published egress ranges ([IP ranges doc](https://developer.hashicorp.com/terraform/cloud-docs/architectural-details/ip-ranges); the `/api/meta/ip-ranges` endpoint is unavailable while the service is suspended) or from `$IOC_IPS`. Look especially for new IAM users / keys, role-trust changes, snapshot or bucket-policy changes.
- **VCS audit log:** activity by the HCP Terraform OAuth app / GitHub App outside normal run patterns (new deploy keys, webhooks, pushes).
- **DNS / proxy:** `$IOC_DOMAINS`.

Any hit → treat the affected cloud account as compromised and move to full incident response.

---

## Phase 5: Supply-Chain Hygiene (HashiCorp's own guidance)

- **Pin providers with committed lock files** (`.terraform.lock.hcl`); avoid `terraform init -upgrade` and unpinned `version` constraints until HashiCorp closes the investigation.
- **Pin the Terraform CLI** in CI (`hashicorp/setup-terraform` `terraform_version: "x.y.z"`, not `latest`) and pin HashiCorp images by digest.
- Obtain providers only from the Terraform Registry and binaries only from `releases.hashicorp.com`.

```bash
# Unpinned Terraform in CI
s "setup-terraform" --extension yml | tee "$OUT/setup-terraform.txt"     # then check each for terraform_version / latest
# Repos with Terraform but no committed lock file
s "required_providers" --extension tf | cut -d'|' -f1 | sort -u > "$OUT/tf-repos.txt"
s "provider" --filename .terraform.lock.hcl | cut -d'|' -f1 | sort -u > "$OUT/lock-repos.txt"
comm -23 "$OUT/tf-repos.txt" "$OUT/lock-repos.txt"
```

---

## Pitfalls & Fixes

- **Multi-word code searches are exact phrases.** `gh search code "organization workspaces"` returned 0 in a dry-run against an org full of `cloud` blocks; the single word `workspaces` found them. Keep queries to one token and classify by reading the file.

- **`hashicorp/setup-terraform` alone is not HCP Terraform.** Only a credentials token (`cli_config_credentials_token`, `TF_API_TOKEN`) or a `cloud` / `backend "remote"` block pointing at `app.terraform.io` is.
- **A `cloud {}` block without `hostname` means `app.terraform.io`.** Don't skip it because the hostname is absent.
- **Sensitive variable values cannot be read back** from the API — inventory gives names; rotate from your own source of truth.
- **Dynamic (OIDC) credentials** have nothing to rotate in HCP Terraform; tighten the cloud trust policy (audience, workspace/run-phase conditions) instead.
- **Don't wait for the API.** Revoking cloud keys and VCS app access happens at the provider and works while HCP Terraform is down.
- **HashiCorp's guidance may change.** If HashiCorp publishes scope (which data, which window), narrow Phase 3 to it and note the date.
- **"Not notified" needs to be confirmed, not assumed.** Notices go to the HCP Terraform organization's contacts, who may not be the security team.

---

## Evidence table

| Repo / workspace | Evidence (Phase 1) | HCP Terraform org / workspace | Secrets held (Phase 2) | Rotated (Phase 3) | Misuse found (Phase 4) |
|---|---|---|---|---|---|

## References

- HashiCorp HCSEC-2026-64: https://discuss.hashicorp.com/t/hcsec-2026-64-security-update-regarding-hashicorp-ci-systems/78844
- Customer status thread: https://discuss.hashicorp.com/t/status-on-the-incident/78872 (customer posts only; no HashiCorp reply as of 12 Dec)
- CyberScoop: https://cyberscoop.com/hashicorp-restricts-software-releases-ci-cd-credential-theft/
- SecurityWeek: https://www.securityweek.com/hashicorp-restricts-software-releases-following-cyberattack/
- BleepingComputer: https://www.bleepingcomputer.com/news/security/hashicorp-github-breach-exposes-keys-used-to-publish-software/
- HCP Terraform dependency lock files: https://developer.hashicorp.com/terraform/language/files/dependency-lock
