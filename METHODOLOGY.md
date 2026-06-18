# Methodology: Mitigation-Aware CI/CD Vulnerability Detection

This document describes the detection logic, mitigation taxonomy, and false-positive suppression techniques used by the scanner. It is intended for security researchers who want to understand, audit, or extend the detection rules.

## Threat model

The scanner targets CI/CD pipelines running on GitHub Actions. The attacker model is an external contributor who can open pull requests, create issues, or post comments on a public repository. The attacker cannot push to the default branch or access repository settings directly.

The four attack surfaces are:

1. **Mutable action references.** A workflow that references a third-party action by tag (`@v3`) or branch (`@main`) runs whatever code that ref points to at execution time. If the action's tag is compromised (moved to point at a malicious commit), every consuming workflow is compromised. This is the exact mechanism of CVE-2025-30066.

2. **Privileged code execution from untrusted sources.** `pull_request_target` workflows run in the base repository context with its secrets and a write-scoped GITHUB_TOKEN. If they check out and execute fork-controlled code, the attacker runs arbitrary code with those privileges. This is the "pwn request" pattern documented by the GitHub Security Lab.

3. **Command injection via expression interpolation.** GitHub Actions expressions like `${{ github.event.pull_request.title }}` are string-interpolated into `run:` blocks before the shell sees them. An attacker-crafted PR title containing shell metacharacters achieves command injection.

4. **Cross-workflow artifact trust.** A PR-triggered workflow uploads an artifact; a privileged `workflow_run` consumer downloads and processes it. The artifact content is attacker-controlled.

## Detection architecture

The scanner operates entirely via the GitHub REST API (through the `gh` CLI). For each repository, it:

1. Lists all `.yml`/`.yaml` files in `.github/workflows/`
2. Fetches each file's content via the Contents API
3. Parses the YAML and runs each detection class
4. For artifact poisoning (cross-workflow), analyzes all workflows in the repo together

No clone is required. This lets the scanner scale to hundreds of repositories per run without significant disk or bandwidth cost.

## Mitigation detection (v2)

The core contribution of the v2 scanner is mitigation-aware severity adjustment. For each finding, the scanner checks whether hardening patterns are present and adjusts the severity accordingly. This section documents each mitigation and its effect.

### Pwn-request mitigations

#### 1. `persist-credentials: false`

```yaml
- uses: actions/checkout@v4
  with:
    ref: ${{ github.event.pull_request.head.sha }}
    persist-credentials: false
```

When `persist-credentials: false` is set on the checkout step, the GITHUB_TOKEN is not written to `.git/config`. This prevents the most common exfiltration vector (reading the token from the git config). However, secrets injected via environment variables are still accessible if the workflow executes fork code.

**Effect:** Severity downgraded from CRITICAL to MEDIUM. Still marked exploitable if fork code executes.

#### 2. Insider-only gating

```yaml
jobs:
  build:
    if: github.event.pull_request.head.repo.full_name == github.repository
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
```

This condition ensures the job only runs for PRs from branches within the same repository, not from forks. External contributors cannot trigger the privileged path.

**Effect:** Severity downgraded to LOW. Marked not exploitable.

#### 3. Data-only sync pattern

Some workflows check out the PR head to extract specific data (a file, a hash, a diff), then reset to a trusted branch before doing anything with it. The pattern is:

```bash
cp some-file.txt /tmp/
git checkout -B trusted-branch origin/main
cp /tmp/some-file.txt .
```

The workflow never executes code from the PR checkout.

**Effect:** Severity downgraded to LOW. Marked not exploitable.

#### 4. No PR-code execution after checkout

The scanner walks all steps after the privileged checkout and checks whether any of them execute code from the PR workspace. It distinguishes between:

**Execution patterns** (flagged):
- Direct script execution: `./build.sh`, `./scripts/test.py`
- Build systems: `make`, `cargo build`, `npm install`, `pip install -e .`, `go test`
- Shell wrappers: `./gradlew`, `./mvnw`
- Eval: `eval $SOMETHING`

**Safe patterns** (not flagged):
- File-read commands: `cat`, `grep`, `find`, `jq`, `diff`
- Git operations: `git status`, `git log`, `git diff`
- Shell builtins: `echo`, `if`, `for`, `export`, `cd`
- File manipulation: `cp`, `mv`, `rm`, `mkdir`
- Known safe actions: `actions/upload-artifact`, `actions/cache`, `actions/setup-*`

**Effect:** If no execution pattern is detected after checkout, severity is downgraded to LOW and the finding is marked not exploitable.

#### 5. Hardened Python heredocs

Some workflows run Python code via heredoc (`python3 << 'EOF'`). If the Python script scrubs `sys.path` before importing (removing `""` and `"."` from the path), it prevents the PR checkout from hijacking imports via path traversal.

```python
sys.path = [p for p in sys.path if p not in ("", ".")]
```

**Effect:** The heredoc body is excluded from the execution-pattern check.

#### 6. Freshly-cloned local actions

If a workflow step git-clones an action into `.github/actions/<name>` from a trusted source, and a subsequent step uses `./.github/actions/<name>`, the local action is running trusted code (not code from the PR checkout).

**Effect:** These local action uses are excluded from the execution-pattern check.

### Excessive-token-scope refinements (v2)

The v1 scanner flagged every workflow without a `permissions:` block that uses third-party actions. The v2 scanner applies two filters:

1. **Trigger filter.** Only workflows with attacker-controlled triggers (`pull_request`, `pull_request_target`, `issue_comment`, `issues`, `discussion`, `workflow_run`, etc.) are flagged. Push-only or workflow_dispatch-only workflows are not externally triggerable and pose lower risk.

2. **First-party filter.** GitHub-maintained actions (`actions/*`, `github/*`) are lower supply-chain risk even when unpinned. If only first-party actions are unpinned, the finding is downgraded to LOW.

### Artifact-poisoning refinements (v2)

1. **workflow_run requirement.** Only flag artifact download in `workflow_run`-triggered workflows. A workflow that also has `schedule` or `push` triggers downloads artifacts from its own runs (same trust level), not from PR-triggered runs.

2. **Dependabot-gated pairs.** If both the uploader and downloader workflows are gated on `github.actor != 'dependabot[bot]'`, the artifact path is not attacker-controlled.

### Secret-exfiltration refinements (v2)

**Same-corporate-group suppression.** `secrets: inherit` to a reusable workflow in the same corporate group (e.g., `google` -> `GoogleCloudPlatform`, `microsoft` -> `Azure`) is lower risk since both orgs are operationally controlled by the same entity. These findings are downgraded to LOW.

Corporate group mappings:
- Google: `google`, `googlecloudplatform`, `googleapis`, `googlechrome`, `googlecontainertools`
- Microsoft: `microsoft`, `azure`, `microsoftdocs`, `azure-samples`, `dotnet`
- AWS: `aws`, `amazonaws`, `amzn`, `amazon-archives`, `awsdocs`, `awslabs`
- And others

## Expression injection detection

The scanner checks 19 attacker-controlled expression patterns in `run:` blocks:

| Expression | Attack surface |
|-----------|---------------|
| `github.event.pull_request.title` | PR title |
| `github.event.pull_request.body` | PR body |
| `github.event.issue.title` | Issue title |
| `github.event.issue.body` | Issue body |
| `github.event.comment.body` | Issue/PR comment |
| `github.event.review.body` | Review body |
| `github.event.review_comment.body` | Review comment |
| `github.head_ref` | Branch name |
| `github.event.pull_request.head.ref` | PR source branch |
| `github.event.pull_request.head.label` | PR head label |
| `github.event.head_commit.message` | Commit message |
| `github.event.head_commit.author.name` | Commit author |
| `github.event.head_commit.author.email` | Commit email |
| `github.event.workflow_run.head_branch` | workflow_run branch |
| `github.event.workflow_run.head_commit.message` | workflow_run commit |
| `github.event.discussion.title` | Discussion title |
| `github.event.discussion.body` | Discussion body |
| `github.event.pages[*].page_name` | Pages event |
| `github.event.commits[*].message` | Push commit messages |

The fix for all of these is to pass the value through an `env:` intermediary:

```yaml
- env:
    VALUE: ${{ github.event.pull_request.title }}
  run: echo "$VALUE"
```

## SHA-pinning audit

The SHA-pinning auditor classifies every `uses:` directive in every workflow as:

- **pinned** - references a full 40-character hex SHA
- **unpinned** - references a mutable tag or branch
- **local** - `./path` reference (same repo, not a supply-chain risk)
- **docker** - `docker://` reference
- **reusable** - reusable workflow reference (`org/repo/.github/workflows/file.yml@ref`)
- **same_org** - action from the same organization being audited

For unpinned third-party actions, the auditor resolves the tag to its current commit SHA via the git refs API, handling both lightweight and annotated tags. This lets the report propose exact `@<sha>` replacements.

## Verification before disclosure

Every machine-generated finding must be **manually verified** before any disclosure or pull request. The scanner identifies candidates; a human confirms:

- Which event triggers the workflow
- What token scope the job holds
- Whether fork code actually executes in the privileged context
- Whether the injected value is genuinely attacker-controlled
- Whether the exploitation path is reachable end-to-end

This verification step is what separates a credible disclosure from scanner noise.

## Limitations

- The scanner operates on static YAML analysis. It cannot detect runtime-only vulnerabilities (e.g., a `run:` block that dynamically constructs and evaluates a command).
- Expression injection detection does not track data flow through environment variables or file writes. A value written to a file and later `source`d would not be caught.
- The `pull_request_target` execution-pattern check is heuristic-based. Novel execution patterns (new build systems, custom scripts with unusual names) may not be recognized.
- The scanner fetches the default branch only. Vulnerabilities in non-default branch workflows are not detected.
- Rate limits on the GitHub API constrain scanning speed. The scanner includes adaptive backoff but large orgs may take several minutes.

## References

- [GitHub Actions Security: Preventing pwn requests](https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/)
- [GitHub Actions Security: Untrusted input](https://securitylab.github.com/resources/github-actions-untrusted-input/)
- [CVE-2025-30066: tj-actions/changed-files compromise](https://github.com/advisories/GHSA-mrrh-fwg8-r2c3)
- [OpenSSF Scorecard](https://github.com/ossf/scorecard)
- [GitHub: Security hardening for GitHub Actions](https://docs.github.com/en/actions/security-for-github-actions/security-hardening-for-github-actions)
- [SLSA Supply Chain Levels](https://slsa.dev/)
