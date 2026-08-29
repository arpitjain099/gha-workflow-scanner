# gha-workflow-scanner

Mitigation-aware CI/CD vulnerability scanner for GitHub Actions workflows. Audits an organization's public repositories for exploitable workflow patterns, detects hardening already in place, and produces actionable findings with low false-positive rates.

Built from practical experience hardening CI/CD pipelines across 110+ open-source organizations including Apache, Google, Kubernetes, CNCF, and U.S. federal agencies (CISA, NIST, GSA, NASA). The scanner methodology has produced multiple privately disclosed CVE-class vulnerabilities and hundreds of merged hardening contributions. See [METHODOLOGY.md](METHODOLOGY.md) for the full technical details.

## Why this exists

GitHub Actions workflows are one of the highest-leverage attack surfaces in the software supply chain. A single misconfigured `pull_request_target` trigger can hand repository secrets to any fork contributor. The March 2025 compromise of `tj-actions/changed-files` (CVE-2025-30066) demonstrated that a backdoored mutable tag propagates instantly to every consuming workflow.

Existing static analysis tools (OpenSSF Scorecard's `Dangerous-Workflow` check, actionlint) flag patterns without checking whether the workflow already contains hardening. This produces high false-positive rates that train maintainers to ignore the warnings. The core contribution of this scanner is **mitigation-aware severity adjustment**: it recognizes hardening patterns present in the workflow and downgrades severity accordingly, so the output is low-noise enough to act on.

## Vulnerability classes

The scanner targets five vulnerability classes, each mapped to a real-world exploitation path:

### 1. Pwn Request (CRITICAL)

Workflows triggered by `pull_request_target` run in the base repository context with its secrets and a write-scoped `GITHUB_TOKEN`. If the workflow checks out the fork's PR head and executes code from it, any external contributor can run arbitrary code with those privileges.

**Vulnerable pattern:**
```yaml
on: pull_request_target
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: ./build.sh  # executes attacker-controlled code with secrets
```

The scanner detects this pattern and checks for five distinct mitigations (see [METHODOLOGY.md](METHODOLOGY.md#mitigation-detection)).

### 2. Expression Injection (HIGH)

Attacker-controlled GitHub event data interpolated directly into `run:` blocks enables command injection in the runner. The scanner checks 19 injectable expression patterns including PR titles, PR bodies, issue comments, branch names, and commit messages.

**Vulnerable pattern:**
```yaml
- run: echo "PR title is ${{ github.event.pull_request.title }}"
```

**Fixed:**
```yaml
- env:
    TITLE: ${{ github.event.pull_request.title }}
  run: echo "PR title is $TITLE"
```

### 3. Artifact Poisoning (MEDIUM)

A PR-triggered workflow uploads an artifact that is later downloaded and consumed by a privileged `workflow_run` consumer. The attacker controls the artifact content via the PR.

The v2 scanner tightens detection to require the downloader to be chained via `workflow_run` (the only true cross-workflow poisoning vector) and skips dependabot-gated pairs.

### 4. Secret Exfiltration (MEDIUM)

`secrets: inherit` passed to external (cross-organization) reusable workflows exposes all repository secrets to code controlled by another org. The v2 scanner suppresses findings where both orgs belong to the same corporate group (e.g., `google` and `GoogleCloudPlatform`).

### 5. Excessive Token Scope (MEDIUM)

Without an explicit `permissions:` block, the default `GITHUB_TOKEN` holds broad write access. Combined with an unpinned third-party action, the blast radius of any supply-chain compromise is the full default-token surface. The v2 scanner only flags this when (a) the workflow has an attacker-controlled trigger and (b) at least one third-party action is unpinned.

## Tools

### `scan_workflow_vulns_v3.py` - triage layer (use this one)

v3 is what you want. It keeps every detector from v2 and adds the triage that decides
whether a flag is reachable by someone outside the project.

- **Gate model.** Recognises insider-only comparisons (against `github.repository` or a
  literal `org/repo`), actor and comment-author allowlists, `author_association` checks,
  maintainer-applied labels, protected `environment:` blocks, `merged == true`, and the
  policy-job shape where one job computes an authorization decision and the rest depend on
  its output. Gates are resolved through `needs:`, because a job whose dependency is
  skipped is itself skipped.
- **Trigger reachability.** An interpolated expression is only a finding if one of the
  workflow's own triggers can populate it. `github.head_ref` in a `push`-only workflow is
  empty and gets suppressed rather than reported.
- **Fork context.** Under a plain `pull_request` trigger a fork gets a read-only token and
  no secrets, so the ceiling is code execution on a throwaway runner. Those come out
  MEDIUM, not HIGH.
- **`workflow_run` provenance.** Resolves the named upstream workflows in the same repo. If
  every one of them only fires on base-repo events, `head_branch` is not outsider
  controlled and the finding is suppressed.
- **`scan_poisoned_env_chain`.** A chained class: a privileged job downloads an artifact, a
  value is lifted out of it into `$GITHUB_ENV`, and a later step interpolates
  `${{ env.NAME }}` into a `run:` script. Every hop looks harmless alone, which is why
  single-step detectors miss it.

```sh
python3 scan_workflow_vulns_v3.py <org>
```

Findings carry `severity`, `severity_after_hardening`, `gates`, `reachable_triggers` and a
`triage` string saying in plain words why the severity moved. On a 2608-repository corpus
this took 41 HIGH-or-CRITICAL flags from v2 down to zero, and every one of the 41 was
confirmed by hand to be unreachable. See [RESULTS.md](RESULTS.md).

### Scanning a whole corpus offline

`fetch_corpus.py` caches every workflow file for a list of repositories, then
`run_corpus_scan_v3.py` scans the cache. Listing uses the REST API, file bodies come from
`raw.githubusercontent.com`, so a 2608-repo fetch stays well inside the hourly budget and
the scan itself costs nothing. Point both at a JSON list of `{"full_name": "org/repo"}`
via `CORPUS_REPOS`, and at a cache directory via `CORPUS_CACHE`.

### `scan_workflow_vulns_v2.py` - mitigation-aware scanner (superseded by v3)

The primary scanner. Detects all five vulnerability classes with hardening-aware severity adjustment.

```bash
python3 scan_workflow_vulns_v2.py <org> [--verbose]
```

Each finding includes:
- `severity` - raw pattern severity (CRITICAL/HIGH/MEDIUM/LOW)
- `severity_after_hardening` - adjusted severity accounting for detected mitigations
- `confidence` - high, medium, or low
- `hardening` - list of mitigations detected
- `exploitable` - true only if no hardening pattern detected
- `remediation` - specific fix guidance

### `scan_workflow_vulns.py` - CI/CD Vulnerability Scanner (v1)

The original scanner without mitigation detection. Useful as a baseline or when you want raw findings without severity adjustment.

```bash
python3 scan_workflow_vulns.py <org> [--verbose]
```

### `audit_sha_pinning.py` - SHA Pinning Audit

Finds third-party GitHub Actions referenced by mutable tags (`@v3`, `@main`) instead of full commit SHAs. Resolves each tag to its current SHA so the report proposes exact pinned replacements. Maps to the OpenSSF Scorecard `Pinned-Dependencies` check.

```bash
python3 audit_sha_pinning.py <org> [--no-resolve]
```

Produces both a machine-readable JSON report and a human-readable markdown summary with per-repo scores.

### `audit_org_workflows.py` - Permissions Audit

Classifies every workflow in an org as:
- **hardened** - has a `permissions:` block (top-level or per-job)
- **needs_permissions** - no `permissions:` block anywhere
- **reusable** - `on: workflow_call` (skip; adding permissions intersects with caller grants)

```bash
python3 audit_org_workflows.py <org>
```

## Prerequisites

- Python 3.9+
- [PyYAML](https://pypi.org/project/PyYAML/): `pip install pyyaml`
- [GitHub CLI](https://cli.github.com/) (`gh`), authenticated: `gh auth login`

All GitHub API calls go through `gh api`. No token is handled directly by the scripts.

## Quick start

```bash
git clone https://github.com/arpitjain099/gha-workflow-scanner.git
cd gha-workflow-scanner
pip install -r requirements.txt

# Run the scanner against an org
python3 scan_workflow_vulns_v2.py apache --verbose

# Audit SHA pinning across an org's workflows
python3 audit_sha_pinning.py apache

# Check which workflows need permissions blocks
python3 audit_org_workflows.py apache
```

## Cached inventories

By default, the scanners fetch the top 30 most-recently-pushed repos for the given org via the GitHub API. For repeated scans or offline work, cache the inventory:

```bash
mkdir -p inventory
gh api '/orgs/<org>/repos?per_page=30&sort=pushed' > inventory/<org>.json
```

The scanners check `inventory/<org>.json` before falling back to a live API call.

## Sample finding (v2)

```json
{
  "repo": "example-org/example-repo",
  "workflow": "ci.yml",
  "class": "pwn_request",
  "severity": "CRITICAL",
  "severity_after_hardening": "LOW",
  "confidence": "low",
  "line": 42,
  "job": "build",
  "hardening": [
    "persist-credentials: false on PR checkout",
    "no PR-code execution detected in subsequent steps"
  ],
  "exploitable": false,
  "remediation": "Avoid checking out PR head in pull_request_target workflows. If needed, use a two-workflow approach: PR workflow uploads artifact, separate workflow downloads and processes it. Otherwise ensure persist-credentials: false AND no PR code is executed under the elevated context."
}
```

Raw severity: CRITICAL (pull_request_target + checkout of PR head). Adjusted: LOW, because the workflow has `persist-credentials: false` and no subsequent step executes code from the checkout. Not exploitable.

## Responsible disclosure

This tooling is for defensive security auditing. If you find a genuine vulnerability:

- Use the project's private security reporting channel (SECURITY.md, GitHub Security Advisories, or bug bounty program) if available
- Do not open public issues or PRs that describe the exploitation path for unpatched vulnerabilities
- Follow coordinated disclosure practices
- All machine-generated findings should be **manually verified** before any disclosure

## Measured results

[RESULTS.md](RESULTS.md) has the August 2026 corpus run: 99 organizations, 2608
repositories, 14482 workflow files, and what survived triage. Read it before trusting any
severity this tool prints.

## Related work

- [OpenSSF Scorecard](https://github.com/ossf/scorecard) - broader supply-chain security checks; this scanner goes deeper on CI/CD-specific patterns
- [actionlint](https://github.com/rhysd/actionlint) - GitHub Actions linter focused on syntax and best practices
- [StepSecurity Harden-Runner](https://github.com/step-security/harden-runner) - runtime monitoring for GitHub Actions
- GitHub's [Security hardening for GitHub Actions](https://docs.github.com/en/actions/security-for-github-actions/security-hardening-for-github-actions) documentation

## License

Apache License 2.0. See [LICENSE](LICENSE).
