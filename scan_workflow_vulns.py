#!/usr/bin/env python3
"""CI/CD Vulnerability Scanner for GitHub Actions workflows.

Scans an org's top-30 repos for exploitable vulnerability classes:
  1. Pwn Request (CRITICAL) - pull_request_target + checkout of PR head
  2. Expression Injection (HIGH) - unsanitized event data in run: blocks
  3. Artifact Poisoning (MEDIUM) - cross-workflow artifact trust
  4. Secret Exfiltration (MEDIUM) - secrets: inherit to external workflows
  5. Excessive Token Scope (MEDIUM) - no permissions + third-party actions

Detection only. Does NOT open PRs, file issues, or attempt exploitation.

Usage:
    python3 scan_workflow_vulns.py <org>
    python3 scan_workflow_vulns.py <org> --verbose
"""
from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import date
from typing import Any, Dict, List, Optional, Tuple

try:
    import yaml
except ImportError:
    print("ERROR: PyYAML required. Install with: pip install pyyaml", file=sys.stderr)
    sys.exit(1)

HERE = os.path.dirname(os.path.abspath(__file__))
VERBOSE = "--verbose" in sys.argv or "-v" in sys.argv

# ---------------------------------------------------------------------------
# GitHub API helpers (reuses gh CLI, same pattern as audit_org_workflows.py)
# ---------------------------------------------------------------------------

_rate_limit_wait = 0  # seconds to sleep before next API call (adaptive)


def gh_api(path: str, retries: int = 2) -> Tuple[int, str]:
    """Call gh api, with basic retry + rate-limit backoff."""
    global _rate_limit_wait
    for attempt in range(retries + 1):
        if _rate_limit_wait > 0:
            time.sleep(_rate_limit_wait)
        p = subprocess.run(
            ["gh", "api", path],
            capture_output=True, text=True,
            timeout=int(os.environ.get("GH_API_TIMEOUT", "30")),
        )
        if p.returncode == 0:
            _rate_limit_wait = max(0, _rate_limit_wait - 0.1)
            return 0, p.stdout
        # Rate limit (gh returns 1 with "rate limit" in stderr)
        if "rate limit" in p.stderr.lower() or "secondary rate" in p.stderr.lower():
            wait = min(60, 5 * (attempt + 1))
            print(f"    rate-limited, waiting {wait}s...", file=sys.stderr)
            _rate_limit_wait = wait
            time.sleep(wait)
            continue
        # 404 or other non-retryable
        if "404" in p.stderr or '"status":"404"' in p.stdout:
            return p.returncode, p.stdout
        if attempt < retries:
            time.sleep(1)
    return p.returncode, p.stdout


def fetch_workflow_content(full_name: str, filename: str) -> Optional[str]:
    """Fetch a single workflow file's content via the Contents API."""
    rc, out = gh_api(f"/repos/{full_name}/contents/.github/workflows/{filename}")
    if rc != 0:
        return None
    try:
        meta = json.loads(out)
    except json.JSONDecodeError:
        return None
    if meta.get("encoding") != "base64":
        return None
    try:
        return base64.b64decode(meta["content"]).decode("utf-8", errors="replace")
    except Exception:
        return None


def list_workflow_files(full_name: str) -> Optional[List[str]]:
    """List .yml/.yaml files in a repo's .github/workflows/ directory."""
    rc, out = gh_api(f"/repos/{full_name}/contents/.github/workflows")
    if rc != 0:
        return None
    try:
        items = json.loads(out)
    except json.JSONDecodeError:
        return None
    if not isinstance(items, list):
        return None
    return [
        it["name"] for it in items
        if it.get("type") == "file" and it["name"].endswith((".yml", ".yaml"))
    ]


# ---------------------------------------------------------------------------
# YAML helpers
# ---------------------------------------------------------------------------

def safe_parse_yaml(content: str) -> Optional[dict]:
    """Parse YAML, returning None on failure."""
    try:
        doc = yaml.safe_load(content)
        if isinstance(doc, dict):
            return doc
        return None
    except Exception:
        return None


def get_triggers(doc: dict) -> List[str]:
    """Extract trigger names from the 'on' key (True is how YAML parses bare `on:`)."""
    on_val = doc.get("on") or doc.get(True)
    if on_val is None:
        return []
    if isinstance(on_val, str):
        return [on_val]
    if isinstance(on_val, list):
        return [str(t) for t in on_val]
    if isinstance(on_val, dict):
        return list(on_val.keys())
    return []


def has_permissions_block(doc: dict) -> bool:
    """Check if the workflow has a top-level permissions block."""
    return "permissions" in doc


def get_permissions(doc: dict) -> Any:
    """Return the top-level permissions value (could be dict, string, or None)."""
    return doc.get("permissions")


def get_job_permissions(job: dict) -> Any:
    """Return a job's permissions value."""
    return job.get("permissions")


def workflow_has_write_perms(doc: dict) -> bool:
    """Determine if a workflow effectively has write permissions.

    Returns True if:
    - No permissions block (default is write-all)
    - permissions is empty dict {} but jobs have write permissions
    - Top-level or any job has explicit write permissions
    """
    top_perms = get_permissions(doc)

    # No permissions block at all = default write-all
    if top_perms is None and "permissions" not in doc:
        return True

    # permissions: write-all or permissions: {} is explicitly restrictive
    if isinstance(top_perms, str) and top_perms in ("write-all",):
        return True

    # Check if any specific permission is write
    if isinstance(top_perms, dict):
        for scope, level in top_perms.items():
            if isinstance(level, str) and "write" in level:
                return True

    # Check job-level permissions
    jobs = doc.get("jobs", {})
    if isinstance(jobs, dict):
        for job_name, job_def in jobs.items():
            if not isinstance(job_def, dict):
                continue
            job_perms = get_job_permissions(job_def)
            if job_perms is None:
                # Inherits top-level; if top-level is None, this is write-all
                if top_perms is None and "permissions" not in doc:
                    return True
            elif isinstance(job_perms, str) and job_perms in ("write-all",):
                return True
            elif isinstance(job_perms, dict):
                for scope, level in job_perms.items():
                    if isinstance(level, str) and "write" in level:
                        return True

    return False


# ---------------------------------------------------------------------------
# Vulnerability detection classes
# ---------------------------------------------------------------------------

# --- Class 1: Pwn Request ---

# Patterns that indicate checkout of the PR head ref in pull_request_target
PWN_CHECKOUT_REF_PATTERNS = [
    re.compile(r"\$\{\{\s*github\.event\.pull_request\.head\.sha\s*\}\}"),
    re.compile(r"\$\{\{\s*github\.event\.pull_request\.head\.ref\s*\}\}"),
    re.compile(r"\$\{\{\s*github\.head_ref\s*\}\}"),
]


def find_line_number(content: str, pattern: str) -> int:
    """Find the line number (1-indexed) where pattern first appears."""
    for i, line in enumerate(content.splitlines(), 1):
        if pattern in line:
            return i
    return 0


def find_line_by_regex(content: str, regex: re.Pattern) -> int:
    """Find the line number (1-indexed) where regex first matches."""
    for i, line in enumerate(content.splitlines(), 1):
        if regex.search(line):
            return i
    return 0


def scan_pwn_request(
    full_name: str, filename: str, content: str, doc: dict
) -> List[Dict]:
    """Class 1: Detect pull_request_target + checkout of PR head."""
    findings = []
    triggers = get_triggers(doc)
    if "pull_request_target" not in triggers:
        return findings

    has_write = workflow_has_write_perms(doc)

    jobs = doc.get("jobs", {})
    if not isinstance(jobs, dict):
        return findings

    for job_name, job_def in jobs.items():
        if not isinstance(job_def, dict):
            continue
        steps = job_def.get("steps", [])
        if not isinstance(steps, list):
            continue

        for step_idx, step in enumerate(steps):
            if not isinstance(step, dict):
                continue
            uses = step.get("uses", "")
            if not isinstance(uses, str):
                continue
            if not uses.startswith("actions/checkout"):
                continue

            # Check the `with:` block for ref pointing to PR head
            with_block = step.get("with", {})
            if not isinstance(with_block, dict):
                continue

            ref_val = str(with_block.get("ref", ""))
            for pat in PWN_CHECKOUT_REF_PATTERNS:
                if pat.search(ref_val):
                    line = find_line_by_regex(content, pat)
                    # Check if subsequent steps run code (making it exploitable)
                    has_run_after = any(
                        isinstance(s, dict) and "run" in s
                        for s in steps[step_idx + 1:]
                    )
                    has_uses_after = any(
                        isinstance(s, dict) and "uses" in s
                        for s in steps[step_idx + 1:]
                    )
                    exploitable = has_write and (has_run_after or has_uses_after)

                    findings.append({
                        "repo": full_name,
                        "workflow": filename,
                        "class": "pwn_request",
                        "severity": "CRITICAL",
                        "line": line,
                        "detail": (
                            f"pull_request_target trigger with actions/checkout "
                            f"using ref: {ref_val.strip()} in job '{job_name}'. "
                            f"{'Subsequent steps execute code.' if has_run_after else 'Subsequent steps use actions.'}"
                            f"{'' if has_write else ' (permissions may limit impact)'}"
                        ),
                        "exploitable": exploitable,
                        "remediation": (
                            "Avoid checking out PR head in pull_request_target workflows. "
                            "If needed, use a two-workflow approach: PR workflow uploads "
                            "artifact, separate workflow downloads and processes it."
                        ),
                    })
                    break  # one finding per step

    return findings


# --- Class 2: Expression Injection ---

# Expressions that carry attacker-controlled data
INJECTABLE_EXPRESSIONS = [
    r"\$\{\{\s*github\.event\.issue\.title\s*\}\}",
    r"\$\{\{\s*github\.event\.issue\.body\s*\}\}",
    r"\$\{\{\s*github\.event\.pull_request\.title\s*\}\}",
    r"\$\{\{\s*github\.event\.pull_request\.body\s*\}\}",
    r"\$\{\{\s*github\.event\.comment\.body\s*\}\}",
    r"\$\{\{\s*github\.event\.review\.body\s*\}\}",
    r"\$\{\{\s*github\.event\.review_comment\.body\s*\}\}",
    r"\$\{\{\s*github\.event\.pages\.[^}]*\.page_name\s*\}\}",
    r"\$\{\{\s*github\.event\.commits\.[^}]*\.message\s*\}\}",
    r"\$\{\{\s*github\.event\.head_commit\.message\s*\}\}",
    r"\$\{\{\s*github\.event\.head_commit\.author\.name\s*\}\}",
    r"\$\{\{\s*github\.event\.head_commit\.author\.email\s*\}\}",
    r"\$\{\{\s*github\.event\.workflow_run\.head_branch\s*\}\}",
    r"\$\{\{\s*github\.event\.workflow_run\.head_commit\.message\s*\}\}",
    r"\$\{\{\s*github\.event\.discussion\.title\s*\}\}",
    r"\$\{\{\s*github\.event\.discussion\.body\s*\}\}",
    r"\$\{\{\s*github\.head_ref\s*\}\}",
    # Catch-all for nested event properties that are user-controlled
    r"\$\{\{\s*github\.event\.pull_request\.head\.ref\s*\}\}",
    r"\$\{\{\s*github\.event\.pull_request\.head\.label\s*\}\}",
]
INJECTABLE_REGEXES = [re.compile(expr) for expr in INJECTABLE_EXPRESSIONS]

# Human-friendly labels for each expression pattern
INJECTABLE_LABELS = {
    "github.event.issue.title": "issue title",
    "github.event.issue.body": "issue body",
    "github.event.pull_request.title": "PR title",
    "github.event.pull_request.body": "PR body",
    "github.event.comment.body": "comment body",
    "github.event.review.body": "review body",
    "github.event.review_comment.body": "review comment body",
    "github.event.pages": "pages event data",
    "github.event.commits": "commit message",
    "github.event.head_commit.message": "head commit message",
    "github.event.head_commit.author.name": "commit author name",
    "github.event.head_commit.author.email": "commit author email",
    "github.event.workflow_run.head_branch": "workflow_run head branch",
    "github.event.workflow_run.head_commit.message": "workflow_run commit message",
    "github.event.discussion.title": "discussion title",
    "github.event.discussion.body": "discussion body",
    "github.head_ref": "head ref (branch name)",
    "github.event.pull_request.head.ref": "PR head ref",
    "github.event.pull_request.head.label": "PR head label",
}


def extract_run_blocks_with_lines(content: str) -> List[Tuple[str, int]]:
    """Extract run: block content with their starting line numbers.

    Handles both inline run: and multiline run: | blocks.
    Returns list of (run_content, start_line_number).
    """
    results = []
    lines = content.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.lstrip()

        # Match "run:" or "run: |" or "run: >" or "run: something"
        # but NOT "runs-on:" etc.
        match = re.match(r'^(\s*)(?:-\s+)?run\s*:\s*(.*)', line)
        if match:
            indent = len(match.group(1))
            rest = match.group(2).strip()

            if rest in ("|", "|+", "|-", ">", ">+", ">-"):
                # Multi-line block scalar
                block_lines = []
                j = i + 1
                while j < len(lines):
                    next_line = lines[j]
                    if next_line.strip() == "":
                        block_lines.append("")
                        j += 1
                        continue
                    next_indent = len(next_line) - len(next_line.lstrip())
                    if next_indent <= indent and next_line.strip():
                        break
                    block_lines.append(next_line)
                    j += 1
                block_content = "\n".join(block_lines)
                results.append((block_content, i + 1))
                i = j
                continue
            elif rest and rest not in ("|", ">"):
                # Inline run: <command>
                results.append((rest, i + 1))

        i += 1

    return results


def scan_expression_injection(
    full_name: str, filename: str, content: str, doc: dict
) -> List[Dict]:
    """Class 2: Detect injectable expressions in run: blocks."""
    findings = []
    run_blocks = extract_run_blocks_with_lines(content)

    for run_content, run_start_line in run_blocks:
        for regex in INJECTABLE_REGEXES:
            matches = regex.finditer(run_content)
            for m in matches:
                expr_text = m.group(0)
                # Find the actual line in the content
                # Calculate offset within the run block
                prefix = run_content[:m.start()]
                line_offset = prefix.count("\n")
                actual_line = run_start_line + line_offset

                # Determine label
                label = "attacker-controlled expression"
                for key, lbl in INJECTABLE_LABELS.items():
                    if key in expr_text:
                        label = lbl
                        break

                findings.append({
                    "repo": full_name,
                    "workflow": filename,
                    "class": "expression_injection",
                    "severity": "HIGH",
                    "line": actual_line,
                    "detail": (
                        f"Unsanitized {expr_text} ({label}) used directly "
                        f"in a run: block, enabling command injection"
                    ),
                    "exploitable": True,
                    "remediation": (
                        "Pass the value through an env: intermediary instead of "
                        "inlining in the run: script. Example:\n"
                        "  env:\n"
                        "    TITLE: ${{ github.event.pull_request.title }}\n"
                        "  run: echo \"$TITLE\""
                    ),
                })

    return findings


# --- Class 3: Artifact Poisoning ---

def scan_artifact_poisoning(
    full_name: str, workflows: Dict[str, Tuple[str, dict]]
) -> List[Dict]:
    """Class 3: Detect upload in PR-triggered workflow + download in another.

    Takes all workflows for a repo as {filename: (content, parsed_doc)}.
    """
    findings = []

    uploaders = {}  # filename -> list of artifact names
    downloaders = {}  # filename -> list of artifact names

    for filename, (content, doc) in workflows.items():
        if doc is None:
            continue
        triggers = get_triggers(doc)
        jobs = doc.get("jobs", {})
        if not isinstance(jobs, dict):
            continue

        for job_name, job_def in jobs.items():
            if not isinstance(job_def, dict):
                continue
            steps = job_def.get("steps", [])
            if not isinstance(steps, list):
                continue

            for step in steps:
                if not isinstance(step, dict):
                    continue
                uses = str(step.get("uses", ""))

                if "actions/upload-artifact" in uses:
                    art_name = ""
                    with_block = step.get("with", {})
                    if isinstance(with_block, dict):
                        art_name = str(with_block.get("name", ""))
                    uploaders.setdefault(filename, []).append({
                        "name": art_name,
                        "triggers": triggers,
                        "pr_triggered": (
                            "pull_request" in triggers
                            or "pull_request_target" in triggers
                        ),
                    })

                if "actions/download-artifact" in uses:
                    art_name = ""
                    with_block = step.get("with", {})
                    if isinstance(with_block, dict):
                        art_name = str(with_block.get("name", ""))
                    # Check if subsequent steps run on the artifact
                    downloaders.setdefault(filename, []).append({
                        "name": art_name,
                        "triggers": triggers,
                    })

    # Cross-reference: PR-triggered upload -> download in different workflow
    # Only flag when the downloader runs in a privileged context (workflow_run,
    # push, schedule, etc.) - not when it's also PR-triggered (same trust level).
    privileged_triggers = {
        "push", "schedule", "workflow_dispatch", "workflow_run",
        "release", "repository_dispatch",
    }
    # Deduplicate: one finding per (uploader, downloader) pair
    seen_pairs = set()
    for up_file, up_arts in uploaders.items():
        for up_art in up_arts:
            if not up_art["pr_triggered"]:
                continue
            for down_file, down_arts in downloaders.items():
                if down_file == up_file:
                    continue  # same workflow, less interesting
                pair_key = (up_file, down_file)
                if pair_key in seen_pairs:
                    continue
                for down_art in down_arts:
                    # Downloader must run in a privileged trigger context
                    down_triggers = set(down_art["triggers"])
                    if not down_triggers.intersection(privileged_triggers):
                        continue
                    # Match by name: both named and equal, or either unnamed
                    up_name = up_art["name"]
                    down_name = down_art["name"]
                    # Strip expression syntax for comparison (artifact names
                    # with ${{ }} can't be statically matched)
                    up_static = "${{" not in up_name
                    down_static = "${{" not in down_name
                    name_match = (
                        not up_name or not down_name
                        or (up_static and down_static and up_name == down_name)
                        or not (up_static and down_static)  # expression - can't rule out
                    )
                    if name_match:
                        seen_pairs.add(pair_key)
                        findings.append({
                            "repo": full_name,
                            "workflow": f"{up_file} -> {down_file}",
                            "class": "artifact_poisoning",
                            "severity": "MEDIUM",
                            "line": 0,
                            "detail": (
                                f"PR-triggered workflow '{up_file}' uploads "
                                f"artifact '{up_art['name'] or '(unnamed)'}', "
                                f"which is downloaded by '{down_file}' "
                                f"(triggers: {', '.join(down_art['triggers'])}). "
                                f"Attacker-controlled PR content may flow into "
                                f"privileged workflow via artifact."
                            ),
                            "exploitable": True,
                            "remediation": (
                                "Verify artifact integrity before use. Consider "
                                "using workflow_run trigger with explicit run_id "
                                "and checking the originating PR's merge status."
                            ),
                        })
                        break  # one finding per pair

    return findings


# --- Class 4: Secret Exfiltration via External Reusable Workflows ---

def scan_secret_exfiltration(
    full_name: str, filename: str, content: str, doc: dict
) -> List[Dict]:
    """Class 4: Detect secrets: inherit passed to external reusable workflows."""
    findings = []
    org = full_name.split("/")[0].lower()

    jobs = doc.get("jobs", {})
    if not isinstance(jobs, dict):
        return findings

    for job_name, job_def in jobs.items():
        if not isinstance(job_def, dict):
            continue

        uses = job_def.get("uses", "")
        secrets = job_def.get("secrets", "")

        if not isinstance(uses, str) or not uses:
            continue

        # Check if uses references an external org
        # Format: <owner>/<repo>/.github/workflows/<file>@<ref>
        uses_match = re.match(r"([^/]+)/([^/]+)/", uses)
        if not uses_match:
            continue

        target_org = uses_match.group(1).lower()

        # Same org is generally OK (though still worth noting)
        is_external = target_org != org and target_org not in ("actions", "."),

        if secrets == "inherit" and is_external:
            line = find_line_number(content, "secrets: inherit")
            # Narrow the search to the job block for accuracy
            job_line = find_line_number(content, f"{job_name}:")
            if job_line > 0:
                # Search for secrets: inherit after the job definition
                for i, l in enumerate(content.splitlines()[job_line - 1:], job_line):
                    if "secrets:" in l and "inherit" in l:
                        line = i
                        break

            findings.append({
                "repo": full_name,
                "workflow": filename,
                "class": "secret_exfiltration",
                "severity": "MEDIUM",
                "line": line,
                "detail": (
                    f"Job '{job_name}' passes secrets: inherit to external "
                    f"workflow '{uses}'. All repository secrets are exposed "
                    f"to code in org '{target_org}'."
                ),
                "exploitable": True,
                "remediation": (
                    "Enumerate the specific secrets needed and pass them "
                    "explicitly instead of using secrets: inherit with "
                    "external workflows."
                ),
            })

    return findings


# --- Class 5: Excessive Token Scope + Third-Party Actions ---

# Actions orgs that are considered "first-party" / trusted
TRUSTED_ACTION_ORGS = {
    "actions",
    "github",
    "azure",  # Microsoft-maintained
}


def scan_excessive_token_scope(
    full_name: str, filename: str, content: str, doc: dict
) -> List[Dict]:
    """Class 5: No permissions block + third-party actions = write-all token leak."""
    findings = []

    # Only flag if there's NO top-level permissions block
    if has_permissions_block(doc):
        return findings

    jobs = doc.get("jobs", {})
    if not isinstance(jobs, dict):
        return findings

    third_party_actions = []

    for job_name, job_def in jobs.items():
        if not isinstance(job_def, dict):
            continue

        # If this job has its own permissions block, skip it
        if "permissions" in job_def:
            continue

        steps = job_def.get("steps", [])
        if not isinstance(steps, list):
            continue

        for step in steps:
            if not isinstance(step, dict):
                continue
            uses = str(step.get("uses", ""))
            if not uses or uses.startswith("./"):
                continue  # local action

            # Parse org from uses
            parts = uses.split("/")
            if len(parts) < 2:
                continue
            action_org = parts[0].lower()

            if action_org not in TRUSTED_ACTION_ORGS:
                # Check if pinned to SHA
                is_pinned = "@" in uses and re.search(r"@[0-9a-f]{40}", uses)
                third_party_actions.append({
                    "action": uses,
                    "job": job_name,
                    "pinned": bool(is_pinned),
                })

    if third_party_actions:
        unpinned = [a for a in third_party_actions if not a["pinned"]]
        action_list = ", ".join(
            a["action"] for a in third_party_actions[:5]
        )
        if len(third_party_actions) > 5:
            action_list += f" (+{len(third_party_actions) - 5} more)"

        findings.append({
            "repo": full_name,
            "workflow": filename,
            "class": "excessive_token_scope",
            "severity": "MEDIUM",
            "line": 1,
            "detail": (
                f"No permissions block; default write-all GITHUB_TOKEN "
                f"exposed to {len(third_party_actions)} third-party action(s): "
                f"{action_list}. "
                f"{len(unpinned)} are not SHA-pinned."
            ),
            "exploitable": len(unpinned) > 0,
            "remediation": (
                "Add a top-level permissions: block scoped to minimum "
                "required access. Pin third-party actions to full commit SHA."
            ),
        })

    return findings


# ---------------------------------------------------------------------------
# Main scanner
# ---------------------------------------------------------------------------

def scan_repo(full_name: str) -> List[Dict]:
    """Scan a single repo for all vulnerability classes."""
    all_findings = []

    filenames = list_workflow_files(full_name)
    if filenames is None:
        if VERBOSE:
            print(f"  {full_name}: no .github/workflows/ or API error", file=sys.stderr)
        return []

    if not filenames:
        if VERBOSE:
            print(f"  {full_name}: no workflow files", file=sys.stderr)
        return []

    # Fetch all workflow contents
    workflows: Dict[str, Tuple[str, Optional[dict]]] = {}
    for fname in filenames:
        content = fetch_workflow_content(full_name, fname)
        if content is None:
            continue
        doc = safe_parse_yaml(content)
        if doc is None:
            continue
        # Basic check: must have 'jobs' to be a real workflow
        if "jobs" not in doc:
            continue
        workflows[fname] = (content, doc)

    if VERBOSE:
        print(f"  {full_name}: {len(workflows)} workflow(s) to scan", file=sys.stderr)

    # Run each scanner class
    for fname, (content, doc) in workflows.items():
        all_findings.extend(scan_pwn_request(full_name, fname, content, doc))
        all_findings.extend(scan_expression_injection(full_name, fname, content, doc))
        all_findings.extend(scan_secret_exfiltration(full_name, fname, content, doc))
        all_findings.extend(scan_excessive_token_scope(full_name, fname, content, doc))

    # Artifact poisoning is cross-workflow, so pass all at once
    all_findings.extend(scan_artifact_poisoning(full_name, workflows))

    return all_findings


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("-")]
    if len(args) != 1:
        print("usage: scan_workflow_vulns.py <org> [--verbose]", file=sys.stderr)
        sys.exit(2)

    org = args[0]

    # Check for a cached inventory; otherwise fetch live from the API
    inv_path = os.path.join(HERE, "inventory", f"{org}.json")
    if os.path.exists(inv_path):
        with open(inv_path) as f:
            repos = json.load(f)
    else:
        print(f"Fetching repo list for {org} from GitHub API...", file=sys.stderr)
        rc, out = gh_api(f"/orgs/{org}/repos?sort=pushed&direction=desc&per_page=30")
        if rc != 0:
            print(f"ERROR: could not fetch repos for {org}", file=sys.stderr)
            sys.exit(1)
        repos = json.loads(out)

    # Filter: skip archived and forked repos
    candidates = [r for r in repos if not r.get("archived") and not r.get("fork")]
    print(f"Scanning {len(candidates)} repos in {org} for CI/CD vulnerabilities...",
          file=sys.stderr)

    all_findings: List[Dict] = []
    repos_scanned = 0

    # Serial scanning to be gentle on rate limits (threads cause bursts)
    for repo_info in candidates:
        full_name = repo_info["full_name"]
        try:
            findings = scan_repo(full_name)
            all_findings.extend(findings)
            repos_scanned += 1

            severity_counts = {}
            for f in findings:
                sev = f["severity"]
                severity_counts[sev] = severity_counts.get(sev, 0) + 1

            if findings:
                summary_parts = [f"{v} {k}" for k, v in sorted(severity_counts.items())]
                print(f"  {full_name:<55} {', '.join(summary_parts)}",
                      file=sys.stderr)
            elif VERBOSE:
                print(f"  {full_name:<55} clean", file=sys.stderr)

        except Exception as e:
            print(f"  {full_name:<55} ERROR: {e}", file=sys.stderr)

    # Build summary
    summary = {"critical": 0, "high": 0, "medium": 0, "repos_scanned": repos_scanned}
    class_counts = {}
    for f in all_findings:
        sev_key = f["severity"].lower()
        summary[sev_key] = summary.get(sev_key, 0) + 1
        cls = f["class"]
        class_counts[cls] = class_counts.get(cls, 0) + 1

    report = {
        "org": org,
        "scan_date": str(date.today()),
        "findings": all_findings,
        "summary": summary,
        "class_breakdown": class_counts,
    }

    # Write JSON report
    out_path = f"{org}_vuln_scan.json"
    with open(out_path, "w") as f:
        json.dump(report, f, indent=2)

    # Print summary
    print(f"\n{'='*60}", file=sys.stderr)
    print(f"Scan complete: {org}", file=sys.stderr)
    print(f"  Repos scanned: {repos_scanned}", file=sys.stderr)
    print(f"  Total findings: {len(all_findings)}", file=sys.stderr)
    print(f"    CRITICAL: {summary['critical']}", file=sys.stderr)
    print(f"    HIGH:     {summary['high']}", file=sys.stderr)
    print(f"    MEDIUM:   {summary['medium']}", file=sys.stderr)
    if class_counts:
        print(f"  By class:", file=sys.stderr)
        for cls, cnt in sorted(class_counts.items(), key=lambda x: -x[1]):
            print(f"    {cls}: {cnt}", file=sys.stderr)
    print(f"  Report: {out_path}", file=sys.stderr)
    print(f"{'='*60}", file=sys.stderr)

    return report


if __name__ == "__main__":
    main()
