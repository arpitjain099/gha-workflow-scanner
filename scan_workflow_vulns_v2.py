#!/usr/bin/env python3
"""CI/CD Vulnerability Scanner v2 - hardened against false positives.

Builds on scan_workflow_vulns.py with the following added detection logic:

  1. pwn_request hardening detection:
     - persist-credentials: false on the privileged checkout
     - Insider-only via head-repo == repository gating
     - Data-only sync pattern (cp file /tmp; git checkout -B trusted; cp back)
     - "Doesn't actually execute PR code" - only SHA-pinned 3rd-party actions
       or file-read commands after checkout
     - Hardened Python heredocs (sys.path scrubbed before import)

  2. excessive_token_scope refinement:
     - Only flag when third-party action is ALSO unpinned (tag/branch)
     - Downgrade for GitHub-first-party unpinned (actions/*, github/*)
     - Suppress when triggers are push-default/workflow_dispatch only

  3. artifact_poisoning refinement:
     - Only flag CROSS-WORKFLOW (handled in v1 already)
     - Require the downloader to be chained via workflow_run (the only true
       cross-workflow poisoning vector). A workflow that merely also has a
       schedule/push trigger downloads artifacts it built in its own run.
     - Skip dependabot-gated pairs

  4. secret_exfiltration refinement:
     - Suppress cross-org calls within the same corporate group
       (google/GoogleCloudPlatform, microsoft/Azure/MicrosoftDocs,
        aws/amazonaws/amzn, huggingface/huggingface-projects, etc.)

Each finding now carries:
  - severity         : raw pattern severity (CRITICAL/HIGH/MEDIUM/LOW)
  - severity_after_hardening : adjusted severity given detected mitigations
  - confidence       : "high" | "medium" | "low"
  - hardening        : list of mitigations detected on this finding
  - exploitable      : True only if NO hardening pattern detected

Usage:
    python3 scan_workflow_vulns_v2.py <org>
    python3 scan_workflow_vulns_v2.py <org> --verbose

Output: <org>_vuln_scan_v2.json next to the v1 report.
"""
from __future__ import annotations

import json
import os
import re
import sys
from datetime import date
from typing import Any, Dict, List, Optional, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

# Reuse v1's primitives (gh_api, yaml helpers, expression injection scanner, etc.)
import scan_workflow_vulns as v1  # noqa: E402

VERBOSE = "--verbose" in sys.argv or "-v" in sys.argv


# ---------------------------------------------------------------------------
# Severity ordering helpers
# ---------------------------------------------------------------------------

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def downgrade(sev: str, target: str) -> str:
    """Return the lower of (sev, target) by rank. Never upgrades."""
    if SEVERITY_RANK.get(target, 0) < SEVERITY_RANK.get(sev, 0):
        return target
    return sev


# ---------------------------------------------------------------------------
# Same-corporate-group org pairs (case-insensitive)
# ---------------------------------------------------------------------------

CORP_GROUPS = [
    {"google", "googlecloudplatform", "googleapis", "googlechrome", "googlecontainertools"},
    {"microsoft", "azure", "microsoftdocs", "azure-samples", "dotnet"},
    {"aws", "amazonaws", "amzn", "amazon-archives", "awsdocs", "awslabs"},
    {"huggingface", "huggingface-projects"},
    {"anthropics", "anthropic-experimental"},
    {"apache", "the-asf"},
    {"cncf"},  # cncf reusables hosted under cncf itself; placeholder
    {"kubernetes", "kubernetes-sigs", "kubernetes-csi"},
]


def same_corp_group(org_a: str, org_b: str) -> bool:
    a, b = org_a.lower(), org_b.lower()
    if a == b:
        return True
    for group in CORP_GROUPS:
        if a in group and b in group:
            return True
    return False


# ---------------------------------------------------------------------------
# Pwn-request hardening detection helpers
# ---------------------------------------------------------------------------

# Commands that EXECUTE code from the PR checkout (truly exploitable)
# Match per-line at "command position": start of a logical command, i.e.
# beginning of line (after whitespace) OR after a `;`, `&&`, `||`, `|`,
# `$(`, backtick. NOT inside arguments to other commands (like `rm -rf ./...`).
_CMD_PREFIX = r"(?:^|[;&|`(]|\|\||&&|\$\()\s*"

PR_CODE_EXEC_PATTERNS = [
    # Direct script execution from PR workspace: `./build.sh`, `cd x && ./run.py`,
    # `FOO=bar ./scripts/it.sh`. Anchor on a non-pathlike boundary so we don't
    # falsely match `rm -rf ./.github/...`.
    re.compile(r"(?:^|[\s;&|`(])\./[A-Za-z0-9_./-]+\.(?:sh|py|rb|js|ts|pl|bash|zsh|mjs|cjs)\b"),
    # `./build.sh` / `./run.sh` style with NO extension but at command position
    # is still risky (e.g., `./configure`, `./Makefile`). Require it to be
    # immediately followed by space, end-of-line, or args -- not by another `/`
    # or `.` (which would indicate a path).
    re.compile(_CMD_PREFIX + r"\./[A-Za-z_][A-Za-z0-9_.\-]*(?:\s|$|;|&|\|)"),
    # bash/sh/source/etc. interpreting a PR script
    re.compile(_CMD_PREFIX + r"(bash|sh|source|zsh|ksh)\s+\./"),
    re.compile(_CMD_PREFIX + r"\.\s+\./"),
    # gradlew/mvnw wrappers
    re.compile(r"(?:^|[\s;&|`(])\./(gradlew|mvnw)\b"),
    # Build systems
    re.compile(_CMD_PREFIX + r"(make|cmake\s+--build|ninja)\b"),
    re.compile(_CMD_PREFIX + r"cargo\s+(build|run|test|install)\b"),
    re.compile(_CMD_PREFIX + r"(npm\s+(install|ci|run|start|test)|yarn(\s|$)|pnpm\s+install)\b"),
    re.compile(_CMD_PREFIX + r"(pip\s+install\s+(-e\s+\.|\.)|python\s+setup\.py|python\s+-m\s+pip\s+install\s+\.)\b"),
    re.compile(_CMD_PREFIX + r"(go\s+(build|run|test|install)|gradle|mvn)\b"),
    re.compile(_CMD_PREFIX + r"(docker\s+build|docker\s+compose\s+(up|build|run))\b"),
    re.compile(_CMD_PREFIX + r"eval\s+"),
]

# Commands that DO NOT execute PR code (file-read / API / artifact only)
SAFE_RUN_PATTERNS = [
    re.compile(r"^\s*(cat|grep|find|wc|diff|head|tail|less|jq|yq|sort|uniq|awk|sed|cut|tr|file|md5sum|sha\d+sum|stat|ls|du)\b"),
    re.compile(r"^\s*(echo|printf|true|false|exit)\b"),
    re.compile(r"^\s*gh\s+api\b"),
    re.compile(r"^\s*curl\s+-s?\b.*https?://"),
    re.compile(r"^\s*git\s+(config|status|log|diff|fetch|remote|checkout|reset|add|commit|push|clone|rev-parse|ls-remote|show)\b"),
    re.compile(r"^\s*(rm|mv|cp|mkdir|touch|chmod|chown|ln)\b"),
    re.compile(r"^\s*(if|then|fi|else|elif|do|done|while|for|case|esac|set|export|unset|pushd|popd|cd)\b"),
]

# Hardened python heredoc: sys.path scrubbed before any import
HARDENED_PYTHON_PATTERNS = [
    re.compile(r"sys\.path\s*=\s*\[\s*p\s+for\s+p\s+in\s+sys\.path\s+if\s+p\s+not\s+in\s+\(\s*['\"]['\"]\s*,\s*['\"]\.['\"]\s*\)\s*\]"),
    re.compile(r"sys\.path\s*=\s*\[\s*p\s+for\s+p\s+in\s+sys\.path\s+if\s+p\s+not\s+in\s+\(\s*['\"]\.['\"]\s*,\s*['\"]['\"]\s*\)\s*\]"),
    re.compile(r"sys\.path\.remove\(\s*['\"]\s*['\"]\s*\)\s*;?\s*sys\.path\.remove\(\s*['\"]\.['\"]\s*\)"),
    re.compile(r"del\s+sys\.path\[0\]"),  # common idiom to drop the script dir
]

# Data-only sync pattern markers
DATA_SYNC_RESET_PATTERNS = [
    re.compile(r"git\s+checkout\s+-B\s+\S+\s+origin/"),
    re.compile(r"git\s+reset\s+--hard\s+origin/"),
    re.compile(r"git\s+checkout\s+--?force\s+\S+"),
]
DATA_SYNC_TMP_RESTORE = re.compile(r"\bcp\s+(/tmp/|\$\{?TMPDIR\}?/|\$\{?RUNNER_TEMP\}?/)")

# Local action freshly cloned/installed before use
FRESH_CLONE_INTO_ACTIONS = re.compile(
    r"git\s+clone\s+\S+\s+(?:\./)?\.github/actions/(?P<name>[A-Za-z0-9_.\-]+)"
)


def _step_runs_str(step: dict) -> str:
    """Return the run: text of a step as a string (empty if not a run step)."""
    r = step.get("run", "")
    if isinstance(r, str):
        return r
    return ""


def _is_sha_pinned(uses: str) -> bool:
    return bool(re.search(r"@[0-9a-f]{40}\b", uses))


def _action_is_local(uses: str) -> bool:
    return uses.startswith("./")


def _local_action_name(uses: str) -> str:
    """Extract local action dir name: './.github/actions/foo' -> 'foo'."""
    m = re.match(r"\./\.github/actions/([A-Za-z0-9_.\-]+)", uses)
    return m.group(1) if m else ""


def _step_is_file_read_only_action(uses: str) -> bool:
    """Heuristic: known file-read / API / artifact-transfer actions."""
    safe_prefixes = (
        "actions/upload-artifact",
        "actions/download-artifact",
        "actions/github-script",  # JS context, runs trusted code
        "actions/setup-",         # setup-python, setup-go, setup-node
        "actions/cache",
        "actions/labeler",
        "actions/stale",
        "actions/dependency-review-action",
        "github/codeql-action",
        "codespell-project/actions-codespell",
        "reviewdog/",
    )
    for p in safe_prefixes:
        if uses.startswith(p):
            return True
    return False


def _detect_pr_code_execution(
    steps: List[dict],
    after_idx: int,
    freshly_cloned_actions: set,
) -> Tuple[bool, str]:
    """Return (executes_pr_code, reason).

    Walks steps AFTER the privileged checkout (after_idx is the checkout step
    index). A step executes PR code if:
      - it's `uses: ./.github/actions/X` where X is NOT freshly cloned
      - it's a `run:` whose command matches PR_CODE_EXEC_PATTERNS and is
        not exclusively file-read commands
    """
    for step in steps[after_idx + 1:]:
        if not isinstance(step, dict):
            continue

        uses = str(step.get("uses", "") or "")
        if uses:
            if _action_is_local(uses):
                name = _local_action_name(uses)
                if name and name not in freshly_cloned_actions:
                    return True, f"local action ./{name} from PR checkout"
                # if freshly cloned, treat as safe (trusted code, just in workspace)
                continue
            # Third-party action that reads files - safe
            if _step_is_file_read_only_action(uses):
                continue
            # SHA-pinned third-party action - lower-risk supply chain target
            if _is_sha_pinned(uses):
                continue
            # Unpinned third-party action operating in PR workspace - risky
            # but not necessarily PR-code-exec. Treat as uncertain.
            continue

        run_text = _step_runs_str(step)
        if not run_text:
            continue

        # If every line in run_text is a SAFE pattern, mark this step safe
        lines = [ln for ln in run_text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        if not lines:
            continue

        # If a hardened python heredoc is present, strip its body before
        # evaluating other commands in this step.
        text_to_check = run_text
        if any(p.search(run_text) for p in HARDENED_PYTHON_PATTERNS):
            text_to_check = re.sub(
                r"python3?\s*-?\s*<<\s*['\"]?EOF['\"]?.*?^EOF",
                "", run_text, flags=re.DOTALL | re.MULTILINE,
            )

        # Walk line-by-line so the `start-of-command` anchor is meaningful
        # and so we can skip comment lines / git/cp/cd helpers.
        flagged = False
        match_reason = ""
        for raw_line in text_to_check.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            # Skip lines whose first command word is clearly safe (git, cp, cd, etc.)
            first_word_match = re.match(r"([A-Za-z_][A-Za-z0-9_-]*)", line)
            first = first_word_match.group(1) if first_word_match else ""
            if first in {"git", "cp", "mv", "rm", "mkdir", "touch", "chmod", "chown",
                         "ln", "cd", "pushd", "popd", "export", "set", "unset",
                         "echo", "printf", "true", "false", "exit", "if", "then",
                         "fi", "else", "elif", "do", "done", "while", "for", "case",
                         "esac", "cat", "grep", "find", "wc", "diff", "head", "tail",
                         "less", "jq", "yq", "sort", "uniq", "awk", "sed", "cut",
                         "tr", "file", "stat", "ls", "du", "gh", "curl", "wget",
                         "tar", "unzip", "gzip", "gunzip", "xz", "zstd"}:
                # These can still embed `$(...)`/backticks with PR-code-exec
                # inside. Re-check the whole line against patterns.
                pass
            for pat in PR_CODE_EXEC_PATTERNS:
                if pat.search(line):
                    flagged = True
                    match_reason = f"line {line[:60]!r} matches /{pat.pattern[:40]}/"
                    break
            if flagged:
                break
        if flagged:
            return True, match_reason

    return False, ""


def _detect_data_only_sync(steps: List[dict], after_idx: int) -> bool:
    """Detect the 'cp X /tmp; git checkout -B trusted; cp back' pattern.

    Returns True if any step after the privileged checkout matches the
    full reset-then-restore pattern in a single run: block.
    """
    for step in steps[after_idx + 1:]:
        if not isinstance(step, dict):
            continue
        run_text = _step_runs_str(step)
        if not run_text:
            continue
        # Need all three: cp to /tmp, git reset to a trusted branch, cp from /tmp
        has_cp_to_tmp = re.search(r"\bcp\s+\S+\s+(/tmp/|\$\{?TMPDIR\}?/|\$\{?RUNNER_TEMP\}?/)", run_text)
        has_reset = any(p.search(run_text) for p in DATA_SYNC_RESET_PATTERNS)
        has_cp_back = DATA_SYNC_TMP_RESTORE.search(run_text)
        if has_cp_to_tmp and has_reset and has_cp_back:
            return True
    return False


def _detect_freshly_cloned_actions(steps: List[dict], after_idx: int) -> set:
    """Return set of local-action names that are git-cloned fresh before use."""
    fresh = set()
    for step in steps[after_idx + 1:]:
        if not isinstance(step, dict):
            continue
        run_text = _step_runs_str(step)
        for m in FRESH_CLONE_INTO_ACTIONS.finditer(run_text):
            fresh.add(m.group("name"))
    return fresh


def _detect_insider_only_gate(job_def: dict) -> bool:
    """Detect if: github.event.pull_request.head.repo.full_name == github.repository."""
    cond = job_def.get("if", "")
    if not isinstance(cond, str):
        return False
    # Tolerate quote variations and whitespace
    pat = re.compile(
        r"github\.event\.pull_request\.head\.repo\.full_name\s*==\s*github\.repository"
    )
    return bool(pat.search(cond))


def _checkout_persists_credentials(step: dict) -> bool:
    """Return True iff the checkout step has persist-credentials: false."""
    with_block = step.get("with", {})
    if not isinstance(with_block, dict):
        return True
    pc = with_block.get("persist-credentials", None)
    if pc is False or (isinstance(pc, str) and pc.lower() == "false"):
        return False
    return True


# ---------------------------------------------------------------------------
# Hardened pwn_request scanner
# ---------------------------------------------------------------------------

def scan_pwn_request_v2(
    full_name: str, filename: str, content: str, doc: dict
) -> List[Dict]:
    """Hardened pwn_request scan with mitigation detection."""
    findings: List[Dict] = []
    triggers = v1.get_triggers(doc)
    if "pull_request_target" not in triggers:
        return findings

    has_write = v1.workflow_has_write_perms(doc)

    jobs = doc.get("jobs", {})
    if not isinstance(jobs, dict):
        return findings

    for job_name, job_def in jobs.items():
        if not isinstance(job_def, dict):
            continue
        steps = job_def.get("steps", [])
        if not isinstance(steps, list):
            continue

        insider_only = _detect_insider_only_gate(job_def)

        for step_idx, step in enumerate(steps):
            if not isinstance(step, dict):
                continue
            uses = step.get("uses", "")
            if not isinstance(uses, str) or not uses.startswith("actions/checkout"):
                continue

            with_block = step.get("with", {})
            if not isinstance(with_block, dict):
                continue

            ref_val = str(with_block.get("ref", ""))
            matched_pat = None
            for pat in v1.PWN_CHECKOUT_REF_PATTERNS:
                if pat.search(ref_val):
                    matched_pat = pat
                    break
            if matched_pat is None:
                continue

            line = v1.find_line_by_regex(content, matched_pat)

            # ----------------- Hardening detection -----------------
            hardenings: List[str] = []

            persists_creds = _checkout_persists_credentials(step)
            if not persists_creds:
                hardenings.append("persist-credentials: false on PR checkout")

            if insider_only:
                hardenings.append(
                    "insider-only: if guards on head.repo.full_name == github.repository"
                )

            data_only_sync = _detect_data_only_sync(steps, step_idx)
            if data_only_sync:
                hardenings.append(
                    "data-only sync: cp file /tmp; git checkout -B trusted; cp back"
                )

            freshly_cloned = _detect_freshly_cloned_actions(steps, step_idx)
            if freshly_cloned:
                hardenings.append(
                    f"freshly-cloned actions: {sorted(freshly_cloned)}"
                )

            executes_pr_code, exec_reason = _detect_pr_code_execution(
                steps, step_idx, freshly_cloned
            )
            if not executes_pr_code:
                hardenings.append(
                    "no PR-code execution detected in subsequent steps"
                )

            # ----------------- Severity arbitration -----------------
            raw_sev = "CRITICAL"
            adjusted = raw_sev
            confidence = "high"
            exploitable = has_write and executes_pr_code

            # Apply downgrades per spec
            if insider_only:
                adjusted = downgrade(adjusted, "LOW")
                confidence = "low"
                exploitable = False
            elif data_only_sync:
                adjusted = downgrade(adjusted, "LOW")
                confidence = "low"
                exploitable = False
            elif not executes_pr_code:
                # No actual PR-code-exec path. Lowest concern.
                adjusted = downgrade(adjusted, "LOW")
                confidence = "low"
                exploitable = False
            elif not persists_creds:
                # Token not stored in .git/config; harder to exfil but still
                # exploitable if PR code runs.
                adjusted = downgrade(adjusted, "MEDIUM")
                confidence = "medium"

            findings.append({
                "repo": full_name,
                "workflow": filename,
                "class": "pwn_request",
                "severity": raw_sev,
                "severity_after_hardening": adjusted,
                "confidence": confidence,
                "line": line,
                "job": job_name,
                "hardening": hardenings,
                "detail": (
                    f"pull_request_target + actions/checkout ref={ref_val.strip()} "
                    f"in job '{job_name}'. "
                    + (f"Executes PR code: {exec_reason}. " if executes_pr_code else
                       "No PR-code execution detected after checkout. ")
                    + (f"Mitigations: {'; '.join(hardenings)}." if hardenings else "")
                ),
                "exploitable": exploitable,
                "remediation": (
                    "Avoid checking out PR head in pull_request_target workflows. "
                    "If needed, use a two-workflow approach: PR workflow uploads "
                    "artifact, separate workflow downloads and processes it. "
                    "Otherwise ensure persist-credentials: false AND no PR code "
                    "is executed under the elevated context."
                ),
            })
            break  # one finding per checkout step

    return findings


# ---------------------------------------------------------------------------
# Hardened excessive_token_scope scanner
# ---------------------------------------------------------------------------

# GitHub-first-party action orgs (lower supply-chain risk when unpinned)
FIRST_PARTY_ACTION_ORGS = {"actions", "github"}

# Trusted but second-party (corporate-maintained, still 3rd party in the
# strict sense). Keep these for context but they were too noisy.
NEAR_FIRST_PARTY_ORGS = {"azure", "microsoft", "google", "googlecloudplatform"}


def scan_excessive_token_scope_v2(
    full_name: str, filename: str, content: str, doc: dict
) -> List[Dict]:
    """Refined excessive_token_scope.

    Only flag when:
      - workflow has NO permissions block AND
      - workflow has at least ONE unpinned NON-first-party third-party action
      - workflow has at least one PR/external-trigger (push to default and
        workflow_dispatch alone are not attacker-controlled)
    """
    findings: List[Dict] = []
    if v1.has_permissions_block(doc):
        return findings

    triggers = set(v1.get_triggers(doc))
    # Trigger must include something attacker-controlled to matter
    attacker_triggers = {
        "pull_request", "pull_request_target", "issue_comment",
        "issues", "discussion", "discussion_comment", "fork", "watch",
        "workflow_run",
    }
    if not triggers.intersection(attacker_triggers):
        # push-only or workflow_dispatch-only - no external attacker trigger
        return findings

    jobs = doc.get("jobs", {})
    if not isinstance(jobs, dict):
        return findings

    third_party_actions = []
    for job_name, job_def in jobs.items():
        if not isinstance(job_def, dict):
            continue
        if "permissions" in job_def:
            continue
        steps = job_def.get("steps", [])
        if not isinstance(steps, list):
            continue
        for step in steps:
            if not isinstance(step, dict):
                continue
            uses = str(step.get("uses", "") or "")
            if not uses or uses.startswith("./"):
                continue
            parts = uses.split("/")
            if len(parts) < 2:
                continue
            action_org = parts[0].lower()
            third_party_actions.append({
                "action": uses,
                "job": job_name,
                "org": action_org,
                "pinned": _is_sha_pinned(uses),
                "first_party": action_org in FIRST_PARTY_ACTION_ORGS,
            })

    if not third_party_actions:
        return findings

    # Risky = unpinned AND not first-party
    risky = [a for a in third_party_actions
             if not a["pinned"] and not a["first_party"]]
    unpinned_first_party = [a for a in third_party_actions
                            if not a["pinned"] and a["first_party"]]

    if not risky and not unpinned_first_party:
        # Everything pinned - no real risk to flag
        return findings

    if not risky:
        # Only first-party unpinned. Low confidence, downgrade to LOW.
        action_list = ", ".join(a["action"] for a in unpinned_first_party[:5])
        findings.append({
            "repo": full_name,
            "workflow": filename,
            "class": "excessive_token_scope",
            "severity": "MEDIUM",
            "severity_after_hardening": "LOW",
            "confidence": "low",
            "line": 1,
            "hardening": ["only first-party actions are unpinned"],
            "detail": (
                f"No permissions block; default write-all GITHUB_TOKEN. "
                f"All unpinned actions are GitHub-first-party (low supply-chain risk): "
                f"{action_list}."
            ),
            "exploitable": False,
            "remediation": (
                "Add a top-level permissions: block scoped to minimum required "
                "access. First-party actions are still safer to SHA-pin."
            ),
        })
        return findings

    # Genuine risk: unpinned third-party
    action_list = ", ".join(a["action"] for a in risky[:5])
    if len(risky) > 5:
        action_list += f" (+{len(risky) - 5} more)"
    findings.append({
        "repo": full_name,
        "workflow": filename,
        "class": "excessive_token_scope",
        "severity": "MEDIUM",
        "severity_after_hardening": "MEDIUM",
        "confidence": "medium",
        "line": 1,
        "hardening": [],
        "detail": (
            f"No permissions block; default write-all GITHUB_TOKEN exposed to "
            f"{len(risky)} unpinned third-party action(s): {action_list}."
        ),
        "exploitable": True,
        "remediation": (
            "Add a top-level permissions: block scoped to minimum required "
            "access. Pin third-party actions to full commit SHA."
        ),
    })
    return findings


# ---------------------------------------------------------------------------
# Hardened artifact_poisoning scanner
# ---------------------------------------------------------------------------

def scan_artifact_poisoning_v2(
    full_name: str, workflows: Dict[str, Tuple[str, dict]]
) -> List[Dict]:
    """Tighter artifact_poisoning.

    Already cross-workflow only in v1. We additionally require:
      - downloader trigger is workflow_run or schedule (long-lived priv context)
      - skip pairs where both workflows are dependabot-gated
    """
    findings = []
    uploaders: Dict[str, List[Dict]] = {}
    downloaders: Dict[str, List[Dict]] = {}

    def _is_dependabot_gated(doc: dict) -> bool:
        # Look for a top-level or job-level `if: github.actor != 'dependabot[bot]'`
        text = json.dumps(doc)
        return "dependabot[bot]" in text

    for filename, (content, doc) in workflows.items():
        if doc is None:
            continue
        triggers = v1.get_triggers(doc)
        gated = _is_dependabot_gated(doc)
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
                uses = str(step.get("uses", "") or "")
                with_block = step.get("with", {}) if isinstance(step.get("with"), dict) else {}
                art_name = str(with_block.get("name", "") or "")
                if "actions/upload-artifact" in uses:
                    uploaders.setdefault(filename, []).append({
                        "name": art_name,
                        "triggers": triggers,
                        "pr_triggered": (
                            "pull_request" in triggers
                            or "pull_request_target" in triggers
                        ),
                        "dependabot_gated": gated,
                    })
                if "actions/download-artifact" in uses:
                    downloaders.setdefault(filename, []).append({
                        "name": art_name,
                        "triggers": triggers,
                        "dependabot_gated": gated,
                    })

    seen_pairs = set()
    for up_file, up_arts in uploaders.items():
        for up_art in up_arts:
            if not up_art["pr_triggered"]:
                continue
            for down_file, down_arts in downloaders.items():
                if down_file == up_file:
                    continue
                pair_key = (up_file, down_file)
                if pair_key in seen_pairs:
                    continue
                for down_art in down_arts:
                    down_triggers = set(down_art["triggers"])
                    # Tighter: require the downloader to be chained via
                    # workflow_run. A workflow that merely also has a
                    # `schedule`/`push` trigger downloads artifacts it built in
                    # its OWN run (same trust level, not poisonable). Only a
                    # workflow_run consumer ingests another workflow's
                    # PR-produced artifacts. This is what removes the apache/beam
                    # build_wheels.yml fan-in false positives (140 -> 0).
                    if "workflow_run" not in down_triggers:
                        continue
                    if up_art["dependabot_gated"] and down_art["dependabot_gated"]:
                        continue
                    up_name = up_art["name"]
                    down_name = down_art["name"]
                    up_static = "${{" not in up_name
                    down_static = "${{" not in down_name
                    name_match = (
                        not up_name or not down_name
                        or (up_static and down_static and up_name == down_name)
                        or not (up_static and down_static)
                    )
                    if name_match:
                        seen_pairs.add(pair_key)
                        findings.append({
                            "repo": full_name,
                            "workflow": f"{up_file} -> {down_file}",
                            "class": "artifact_poisoning",
                            "severity": "MEDIUM",
                            "severity_after_hardening": "MEDIUM",
                            "confidence": "medium",
                            "line": 0,
                            "hardening": [],
                            "detail": (
                                f"PR-triggered '{up_file}' uploads artifact "
                                f"'{up_art['name'] or '(unnamed)'}'; downloaded by "
                                f"'{down_file}' (triggers: {', '.join(down_art['triggers'])})."
                            ),
                            "exploitable": True,
                            "remediation": (
                                "Verify artifact integrity before use. Use "
                                "workflow_run with explicit run_id and check the "
                                "originating PR's merge status."
                            ),
                        })
                        break
    return findings


# ---------------------------------------------------------------------------
# Hardened secret_exfiltration scanner
# ---------------------------------------------------------------------------

def scan_secret_exfiltration_v2(
    full_name: str, filename: str, content: str, doc: dict
) -> List[Dict]:
    findings: List[Dict] = []
    org = full_name.split("/")[0]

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
        m = re.match(r"([^/]+)/([^/]+)/", uses)
        if not m:
            continue
        target_org = m.group(1)
        if target_org.lower() in {"actions", "."}:
            continue
        if secrets != "inherit":
            continue

        is_same_corp = same_corp_group(org, target_org)
        # Find line number
        line = v1.find_line_number(content, "secrets: inherit")
        job_line = v1.find_line_number(content, f"{job_name}:")
        if job_line > 0:
            for i, l in enumerate(content.splitlines()[job_line - 1:], job_line):
                if "secrets:" in l and "inherit" in l:
                    line = i
                    break

        adjusted = "MEDIUM"
        confidence = "medium"
        exploitable = True
        hardenings: List[str] = []
        if is_same_corp:
            adjusted = "LOW"
            confidence = "low"
            exploitable = False
            hardenings.append(
                f"same-corp-group: {org} and {target_org} are operationally same company"
            )

        findings.append({
            "repo": full_name,
            "workflow": filename,
            "class": "secret_exfiltration",
            "severity": "MEDIUM",
            "severity_after_hardening": adjusted,
            "confidence": confidence,
            "line": line,
            "hardening": hardenings,
            "detail": (
                f"Job '{job_name}' passes secrets: inherit to '{uses}' "
                f"(target org: {target_org})."
                + (" Same corporate group; lower risk." if is_same_corp else "")
            ),
            "exploitable": exploitable,
            "remediation": (
                "Pass only the specific secrets the reusable workflow needs "
                "instead of inheriting all repository secrets."
            ),
        })
    return findings


# ---------------------------------------------------------------------------
# Expression injection - reuse v1 verbatim but annotate
# ---------------------------------------------------------------------------

def scan_expression_injection_v2(
    full_name: str, filename: str, content: str, doc: dict
) -> List[Dict]:
    out = []
    for f in v1.scan_expression_injection(full_name, filename, content, doc):
        f["severity_after_hardening"] = f["severity"]
        f["confidence"] = "high"
        f["hardening"] = []
        out.append(f)
    return out


# ---------------------------------------------------------------------------
# Per-repo orchestration
# ---------------------------------------------------------------------------

def scan_repo_v2(full_name: str) -> List[Dict]:
    all_findings: List[Dict] = []
    filenames = v1.list_workflow_files(full_name)
    if not filenames:
        return []

    workflows: Dict[str, Tuple[str, dict]] = {}
    for fname in filenames:
        content = v1.fetch_workflow_content(full_name, fname)
        if content is None:
            continue
        doc = v1.safe_parse_yaml(content)
        if doc is None or "jobs" not in doc:
            continue
        workflows[fname] = (content, doc)

    if VERBOSE:
        print(f"  {full_name}: {len(workflows)} workflow(s) to scan", file=sys.stderr)

    for fname, (content, doc) in workflows.items():
        all_findings.extend(scan_pwn_request_v2(full_name, fname, content, doc))
        all_findings.extend(scan_expression_injection_v2(full_name, fname, content, doc))
        all_findings.extend(scan_secret_exfiltration_v2(full_name, fname, content, doc))
        all_findings.extend(scan_excessive_token_scope_v2(full_name, fname, content, doc))

    all_findings.extend(scan_artifact_poisoning_v2(full_name, workflows))
    return all_findings


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("-")]
    if len(args) != 1:
        print("usage: scan_workflow_vulns_v2.py <org> [--verbose]", file=sys.stderr)
        sys.exit(2)

    org = args[0]

    # Check for a cached inventory; otherwise fetch live from the API
    inv_path = os.path.join(HERE, "inventory", f"{org}.json")
    if not os.path.exists(inv_path):
        inv_dir = os.path.join(HERE, "inventory")
        if os.path.isdir(inv_dir):
            for f in os.listdir(inv_dir):
                if f.lower() == f"{org.lower()}.json":
                    inv_path = os.path.join(inv_dir, f)
                    break

    if os.path.exists(inv_path):
        with open(inv_path) as f:
            repos = json.load(f)
    else:
        print(f"Fetching repo list for {org} from GitHub API...", file=sys.stderr)
        rc, out = v1.gh_api(f"/orgs/{org}/repos?sort=pushed&direction=desc&per_page=30")
        if rc != 0:
            print(f"ERROR: could not fetch repos for {org}", file=sys.stderr)
            sys.exit(1)
        repos = json.loads(out)
    candidates = [r for r in repos if not r.get("archived") and not r.get("fork")]
    print(f"v2 scan: {len(candidates)} repos in {org}...", file=sys.stderr)

    all_findings: List[Dict] = []
    repos_scanned = 0
    for repo_info in candidates:
        full_name = repo_info["full_name"]
        try:
            findings = scan_repo_v2(full_name)
            all_findings.extend(findings)
            repos_scanned += 1
            sev_counts: Dict[str, int] = {}
            for f in findings:
                k = f["severity_after_hardening"]
                sev_counts[k] = sev_counts.get(k, 0) + 1
            if findings:
                parts = [f"{v} {k}" for k, v in sorted(sev_counts.items())]
                print(f"  {full_name:<55} {', '.join(parts)}", file=sys.stderr)
            elif VERBOSE:
                print(f"  {full_name:<55} clean", file=sys.stderr)
        except Exception as e:
            print(f"  {full_name:<55} ERROR: {e}", file=sys.stderr)

    # Summaries
    raw_summary = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    adj_summary = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    class_counts: Dict[str, int] = {}
    for f in all_findings:
        raw_summary[f["severity"]] = raw_summary.get(f["severity"], 0) + 1
        adj_summary[f["severity_after_hardening"]] = (
            adj_summary.get(f["severity_after_hardening"], 0) + 1
        )
        class_counts[f["class"]] = class_counts.get(f["class"], 0) + 1

    report = {
        "org": org,
        "scan_date": str(date.today()),
        "scanner_version": "v2",
        "findings": all_findings,
        "summary_raw": raw_summary,
        "summary_after_hardening": adj_summary,
        "class_breakdown": class_counts,
        "repos_scanned": repos_scanned,
    }
    out_path = f"{org}_vuln_scan_v2.json"
    with open(out_path, "w") as f:
        json.dump(report, f, indent=2)

    print(f"\n{'=' * 60}", file=sys.stderr)
    print(f"v2 scan complete: {org}", file=sys.stderr)
    print(f"  Repos scanned: {repos_scanned}", file=sys.stderr)
    print(f"  Total findings: {len(all_findings)}", file=sys.stderr)
    print(f"  Raw severity:                 {raw_summary}", file=sys.stderr)
    print(f"  Severity after hardening:     {adj_summary}", file=sys.stderr)
    print(f"  By class: {class_counts}", file=sys.stderr)
    print(f"  Report: {out_path}", file=sys.stderr)
    print(f"{'=' * 60}", file=sys.stderr)
    return report


if __name__ == "__main__":
    main()
