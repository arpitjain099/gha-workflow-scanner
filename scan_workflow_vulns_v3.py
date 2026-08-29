#!/usr/bin/env python3
"""CI/CD workflow vulnerability scanner v3.

v2 added mitigation detection for pwn_request but left two gaps that a manual
review of a 2608-repo corpus made obvious:

  1. expression_injection had no triage at all. v2's scan_expression_injection_v2
     copied the raw HIGH straight through. Every flag came out HIGH regardless of
     whether the trigger could even populate the expression, and regardless of
     whether a fork PR would hold any secrets.

  2. The pwn_request gate model recognised exactly one gate shape,
     head.repo.full_name == github.repository. Real repositories gate with
     maintainer-applied labels, actor allowlists, protected environments, a
     literal "org/repo" on either side of the comparison, and by depending on a
     job that carries the gate.

v3 adds a shared gate model, a trigger-reachability model for interpolated
expressions, and workflow_run provenance resolution.

Usage:
    python3 scan_workflow_vulns_v3.py <org> [--verbose]
"""
from __future__ import annotations

import json
import os
import re
import sys
from datetime import date
from typing import Any, Dict, List, Optional, Set, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import scan_workflow_vulns as v1  # noqa: E402
import scan_workflow_vulns_v2 as v2  # noqa: E402

VERBOSE = "--verbose" in sys.argv or "-v" in sys.argv

SEVERITY_RANK = {"SUPPRESSED": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def downgrade(sev: str, target: str) -> str:
    if SEVERITY_RANK.get(target, 0) < SEVERITY_RANK.get(sev, 0):
        return target
    return sev


# ---------------------------------------------------------------------------
# Gate model
# ---------------------------------------------------------------------------

_RE_INSIDER_CTX = re.compile(
    r"github\.event\.pull_request\.head\.repo\.full_name\s*==\s*github\.repository")
_RE_INSIDER_LITERAL = re.compile(
    r"github\.event\.pull_request\.head\.repo\.full_name\s*==\s*'[^']+/[^']+'")
_RE_REPO_LITERAL = re.compile(r"github\.repository\s*==\s*'[^']+/[^']+'")
_RE_NOT_FORK = re.compile(
    r"github\.event\.pull_request\.head\.repo\.fork\s*==\s*false")
_RE_ACTOR_ALLOWLIST = re.compile(
    r"github\.(?:actor|triggering_actor)\s*==\s*'[^']+'")
_RE_LOGIN_ALLOWLIST = re.compile(
    r"github\.event\.(?:comment|issue|pull_request|sender)\.user\.login\s*==\s*'[^']+'")
_RE_AUTHOR_ASSOC = re.compile(
    r"author_association\s*==\s*'(?:OWNER|MEMBER|COLLABORATOR)'")
_RE_LABEL_GATE = re.compile(
    r"contains\(\s*github\.event\.[a-z_]+\.labels\.\*\.name\s*,|"
    r"github\.event\.label\.name\s*==\s*'[^']+'")
_RE_MERGED_GATE = re.compile(r"github\.event\.pull_request\.merged\s*==\s*true")
#: needs.<job>.outputs.<name> == 'true' where <name> reads as an authorization
#: decision. This is the copy-pr-bot / ok-to-test shape: one job decides whether
#: the pull request may run privileged code, every other job depends on it.
_RE_POLICY_OUTPUT = re.compile(
    r"needs\.[\w.-]+\.outputs\.(?:[\w-]*(?:authorized|authorised|allowed|approved|"
    r"privileged|permitted|is_member|is_collaborator|ok_to_test|ok-to-test|safe)"
    r"[\w-]*)\s*==\s*'(?:true|yes)'", re.I)


def _cond_text(job_def: dict) -> str:
    c = job_def.get("if", "")
    return c if isinstance(c, str) else ""


def _gates_on_job(job_def: dict) -> Set[str]:
    """Gates declared directly on this job (its own if: and environment:)."""
    g: Set[str] = set()
    cond = _cond_text(job_def)
    if _RE_INSIDER_CTX.search(cond) or _RE_INSIDER_LITERAL.search(cond) \
            or _RE_NOT_FORK.search(cond):
        g.add("insider-only")
    if _RE_REPO_LITERAL.search(cond):
        g.add("upstream-repo-only")
    if _RE_ACTOR_ALLOWLIST.search(cond) or _RE_LOGIN_ALLOWLIST.search(cond):
        g.add("actor-allowlist")
    if _RE_AUTHOR_ASSOC.search(cond):
        g.add("author-association")
    if _RE_LABEL_GATE.search(cond):
        g.add("maintainer-label")
    if _RE_MERGED_GATE.search(cond):
        g.add("requires-merge")
    if job_def.get("environment"):
        g.add("protected-environment")
    if _RE_POLICY_OUTPUT.search(cond):
        g.add("policy-job-gate")
    return g


def resolve_job_gates(jobs: dict, job_name: str, _seen: Optional[Set[str]] = None) -> Set[str]:
    """Gates on a job, including those inherited through needs:.

    A job whose needs: target is skipped is itself skipped, so a gate on an
    upstream job propagates to everything downstream of it.
    """
    _seen = _seen or set()
    if job_name in _seen:
        return set()
    _seen.add(job_name)
    job_def = jobs.get(job_name)
    if not isinstance(job_def, dict):
        return set()
    gates = _gates_on_job(job_def)
    needs = job_def.get("needs")
    if isinstance(needs, str):
        needs = [needs]
    if isinstance(needs, list):
        for n in needs:
            if isinstance(n, str):
                gates |= resolve_job_gates(jobs, n, _seen)
    return gates


#: Gates that stop an unprivileged external account from reaching the code path.
BLOCKING_GATES = {"insider-only", "actor-allowlist", "author-association",
                  "upstream-repo-only", "policy-job-gate"}
#: Gates that need a maintainer to act first. Real, but not self-service.
MAINTAINER_ACTION_GATES = {"maintainer-label", "protected-environment",
                           "requires-merge"}


# ---------------------------------------------------------------------------
# Trigger reachability for interpolated expressions
# ---------------------------------------------------------------------------

#: expression fragment -> triggers that can populate it with attacker input
EXPR_TRIGGERS: List[Tuple[str, Set[str]]] = [
    ("github.head_ref", {"pull_request", "pull_request_target"}),
    ("pull_request.head.ref", {"pull_request", "pull_request_target"}),
    ("pull_request.title", {"pull_request", "pull_request_target",
                            "issue_comment", "workflow_call"}),
    ("pull_request.body", {"pull_request", "pull_request_target",
                           "issue_comment", "workflow_call"}),
    ("issue.title", {"issues", "issue_comment"}),
    ("issue.body", {"issues", "issue_comment"}),
    ("comment.body", {"issue_comment", "pull_request_review_comment"}),
    ("review.body", {"pull_request_review"}),
    ("workflow_run.head_branch", {"workflow_run"}),
    ("head_commit.message", {"push"}),
    ("commits[0].message", {"push"}),
    ("discussion.title", {"discussion", "discussion_comment"}),
    ("discussion.body", {"discussion", "discussion_comment"}),
]

#: Triggers that run in the base-repository context: secrets are readable and
#: the GITHUB_TOKEN is the repository's own, not a fork-downgraded one.
PRIVILEGED_TRIGGERS = {"pull_request_target", "workflow_run", "issue_comment",
                       "issues", "discussion", "discussion_comment",
                       "pull_request_review", "pull_request_review_comment",
                       "push", "schedule", "workflow_dispatch", "workflow_call"}

#: Triggers an unauthenticated outsider can fire without any repo permission.
EXTERNALLY_FIREABLE = {"pull_request", "pull_request_target", "issue_comment",
                       "issues", "discussion", "discussion_comment",
                       "pull_request_review", "pull_request_review_comment",
                       "fork", "watch"}


def expr_reachable_triggers(expr_text: str, triggers: Set[str]) -> Set[str]:
    for frag, trig in EXPR_TRIGGERS:
        if frag in expr_text:
            return trig & triggers
    # Unknown expression: assume any trigger could populate it.
    return set(triggers)


def upstream_workflow_run_is_external(doc: dict, all_docs: Dict[str, dict]) -> Optional[bool]:
    """For a workflow_run trigger, can an outsider influence the upstream run?

    Returns True if any named upstream workflow is itself fork-reachable,
    False if every upstream workflow only fires on base-repo events,
    None if the upstream workflows could not be resolved.
    """
    on = v1.get_on_block(doc) if hasattr(v1, "get_on_block") else (doc.get(True) or doc.get("on"))
    if not isinstance(on, dict):
        return None
    wr = on.get("workflow_run")
    if not isinstance(wr, dict):
        return None
    names = wr.get("workflows")
    if isinstance(names, str):
        names = [names]
    if not isinstance(names, list) or not names:
        return None
    resolved = 0
    for want in names:
        for _fname, d in all_docs.items():
            if not isinstance(d, dict):
                continue
            if str(d.get("name", "")).strip() != str(want).strip():
                continue
            resolved += 1
            up_trigs = v1.get_triggers(d)
            if {"pull_request", "pull_request_target"} & set(up_trigs):
                return True
    if resolved == 0:
        return None
    return False


# ---------------------------------------------------------------------------
# expression_injection with context discrimination
# ---------------------------------------------------------------------------

def _job_for_line(doc: dict, content: str, line: int) -> Tuple[Optional[str], Optional[dict]]:
    """Best-effort map of a run: line back to the job that contains it."""
    jobs = doc.get("jobs")
    if not isinstance(jobs, dict):
        return None, None
    lines = content.splitlines()
    # Walk upward looking for the nearest "  <job_name>:" at job indentation.
    for i in range(min(line, len(lines)) - 1, -1, -1):
        m = re.match(r"^(\s{0,4})([A-Za-z_][\w.-]*):\s*$", lines[i])
        if m and m.group(2) in jobs:
            return m.group(2), jobs[m.group(2)]
    return None, None


def scan_expression_injection_v3(
    full_name: str, filename: str, content: str, doc: dict,
    all_docs: Optional[Dict[str, dict]] = None,
) -> List[Dict]:
    findings: List[Dict] = []
    triggers = set(v1.get_triggers(doc))
    jobs = doc.get("jobs") if isinstance(doc.get("jobs"), dict) else {}

    for f in v1.scan_expression_injection(full_name, filename, content, doc):
        expr = f["detail"].split()[1] if len(f["detail"].split()) > 1 else ""
        m = re.search(r"\$\{\{[^}]*\}\}", f["detail"])
        if m:
            expr = m.group(0)

        reach = expr_reachable_triggers(expr, triggers)
        job_name, job_def = _job_for_line(doc, content, f.get("line", 0))
        gates = resolve_job_gates(jobs, job_name) if job_name else set()

        hardening: List[str] = []
        adjusted = "HIGH"
        confidence = "high"
        exploitable = True
        reason = ""

        if not reach:
            adjusted = "SUPPRESSED"
            confidence = "high"
            exploitable = False
            reason = (f"no configured trigger populates {expr}; "
                      f"workflow triggers are {sorted(triggers)}")
            hardening.append("expression not reachable under this workflow's triggers")
        else:
            # Provenance for workflow_run: is the upstream fork-reachable?
            if reach == {"workflow_run"} and all_docs is not None:
                ext = upstream_workflow_run_is_external(doc, all_docs)
                if ext is False:
                    adjusted = "SUPPRESSED"
                    exploitable = False
                    confidence = "high"
                    reason = ("upstream workflow_run producers only fire on "
                              "base-repo events, so head_branch is not "
                              "outsider-controlled")
                    hardening.append("workflow_run provenance: base-repo only")

            if adjusted != "SUPPRESSED":
                blocking = gates & BLOCKING_GATES
                if blocking:
                    adjusted = "SUPPRESSED"
                    exploitable = False
                    confidence = "high"
                    reason = f"job gated by {sorted(blocking)}"
                    hardening.extend(sorted(blocking))
                else:
                    maint = gates & MAINTAINER_ACTION_GATES
                    if not (reach & EXTERNALLY_FIREABLE):
                        # push / schedule / workflow_dispatch need repo access.
                        adjusted = "LOW"
                        exploitable = False
                        confidence = "medium"
                        reason = ("only reachable through a trigger that "
                                  "requires push access")
                        hardening.append("trigger requires repository write access")
                    elif reach & PRIVILEGED_TRIGGERS:
                        adjusted = "HIGH"
                        reason = ("runs in the base-repository context, so "
                                  "secrets and a repo-scoped token are in scope")
                    else:
                        # pull_request only: fork PRs get a read-only token and
                        # no secrets, so the ceiling is runner code execution.
                        adjusted = "MEDIUM"
                        confidence = "high"
                        reason = ("fork pull_request runs receive a read-only "
                                  "token and no secrets; impact is code "
                                  "execution on the ephemeral runner")
                        hardening.append("fork pull_request: no secrets in scope")
                    if maint:
                        adjusted = downgrade(adjusted, "MEDIUM")
                        confidence = "medium"
                        hardening.extend(sorted(maint))
                        reason += f"; additionally requires maintainer action ({sorted(maint)})"

        g = dict(f)
        g.update({
            "job": job_name,
            "severity_after_hardening": adjusted,
            "confidence": confidence,
            "exploitable": exploitable,
            "hardening": hardening,
            "triage": reason,
            "reachable_triggers": sorted(reach),
            "gates": sorted(gates),
        })
        findings.append(g)
    return findings


# ---------------------------------------------------------------------------
# pwn_request with the wider gate model
# ---------------------------------------------------------------------------

def scan_pwn_request_v3(
    full_name: str, filename: str, content: str, doc: dict
) -> List[Dict]:
    findings = v2.scan_pwn_request_v2(full_name, filename, content, doc)
    jobs = doc.get("jobs") if isinstance(doc.get("jobs"), dict) else {}
    for f in findings:
        gates = resolve_job_gates(jobs, f.get("job"))
        f["gates"] = sorted(gates)
        blocking = gates & BLOCKING_GATES
        maint = gates & MAINTAINER_ACTION_GATES
        if f["severity_after_hardening"] in ("LOW", "SUPPRESSED"):
            continue
        if blocking:
            f["severity_after_hardening"] = "SUPPRESSED"
            f["exploitable"] = False
            f["confidence"] = "high"
            f["hardening"] = list(f.get("hardening", [])) + sorted(blocking)
            f["triage"] = f"job gated by {sorted(blocking)}"
        elif maint:
            f["severity_after_hardening"] = downgrade(
                f["severity_after_hardening"], "MEDIUM")
            f["confidence"] = "medium"
            f["exploitable"] = False
            f["hardening"] = list(f.get("hardening", [])) + sorted(maint)
            f["triage"] = (
                f"reachable only after maintainer action ({sorted(maint)}); "
                "an insider or a maintainer mistake is still in scope")
    return findings


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def scan_repo_v3(full_name: str) -> List[Dict]:
    all_findings: List[Dict] = []
    filenames = v1.list_workflow_files(full_name)
    if not filenames:
        return []

    workflows: Dict[str, Tuple[str, dict]] = {}
    for fname in filenames:
        content = v1.fetch_workflow_content(full_name, fname)
        if content is None:
            continue
        d = v1.safe_parse_yaml(content)
        if d is None or "jobs" not in d:
            continue
        workflows[fname] = (content, d)

    all_docs = {k: v[1] for k, v in workflows.items()}

    for fname, (content, d) in workflows.items():
        all_findings.extend(scan_pwn_request_v3(full_name, fname, content, d))
        all_findings.extend(
            scan_expression_injection_v3(full_name, fname, content, d, all_docs))
        all_findings.extend(scan_poisoned_env_chain(full_name, fname, content, d))
        all_findings.extend(v2.scan_secret_exfiltration_v2(full_name, fname, content, d))
        all_findings.extend(v2.scan_excessive_token_scope_v2(full_name, fname, content, d))

    all_findings.extend(v2.scan_artifact_poisoning_v2(full_name, workflows))
    return all_findings


# ---------------------------------------------------------------------------
# Chained class: poisoned artifact -> $GITHUB_ENV -> ${{ env.X }} in a run block
# ---------------------------------------------------------------------------
#
# Found by hand during the 2026-08 corpus review, and missed by
# every single-step detector in v1/v2. A privileged workflow_run job downloads an
# artifact produced by a fork pull request, reads a value out of a file in that
# artifact, writes it into $GITHUB_ENV, and a later step interpolates
# ${{ env.NAME }} into a run: script. Each hop looks benign on its own.

_RE_DOWNLOAD_ARTIFACT = re.compile(
    r"uses:\s*(?:actions/download-artifact|dawidd6/action-download-artifact"
    r"|aochmann/actions-download-artifact|marcofaggian/action-download-multiple-artifacts)",
    re.I)
#: NAME=$(jq ... < file) / $(cat file) / $(ls ...) then echo "NAME=..." >> $GITHUB_ENV
_RE_ENV_FROM_FILE = re.compile(
    r"(\w+)=\$\(\s*(?:jq|cat|head|tail|awk|sed|grep|ls|yq|xargs|basename|dirname)\b[^)]*\)")
_RE_ENV_WRITE = re.compile(
    r"echo\s+[\"']?(\w+)=\$\{?(\w+)\}?[\"']?\s*>>\s*[\"']?\$(?:\{)?GITHUB_ENV")
_RE_ENV_INTERP = re.compile(r"\$\{\{\s*env\.(\w+)\s*\}\}")

#: Triggers where the job holds the base repository's secrets and token.
_PRIVILEGED_CHAIN_TRIGGERS = {"workflow_run", "pull_request_target"}


def scan_poisoned_env_chain(
    full_name: str, filename: str, content: str, doc: dict
) -> List[Dict]:
    findings: List[Dict] = []
    triggers = set(v1.get_triggers(doc))
    if not (_PRIVILEGED_CHAIN_TRIGGERS & triggers):
        return findings
    jobs = doc.get("jobs")
    if not isinstance(jobs, dict):
        return findings

    for job_name, job_def in jobs.items():
        if not isinstance(job_def, dict):
            continue
        steps = job_def.get("steps")
        if not isinstance(steps, list):
            continue

        raw = json.dumps(steps, default=str)
        if not _RE_DOWNLOAD_ARTIFACT.search(raw.replace('\\"', '"').replace("\\n", "\n")):
            # `uses:` survives json encoding only as a plain value; check directly.
            if not any(isinstance(s, dict) and isinstance(s.get("uses"), str)
                       and _RE_DOWNLOAD_ARTIFACT.search("uses: " + s["uses"])
                       for s in steps):
                continue

        downloaded_at = None
        for i, s in enumerate(steps):
            if isinstance(s, dict) and isinstance(s.get("uses"), str) \
                    and _RE_DOWNLOAD_ARTIFACT.search("uses: " + s["uses"]):
                downloaded_at = i
                break
        if downloaded_at is None:
            continue

        # Values lifted out of the downloaded tree into $GITHUB_ENV.
        tainted: Dict[str, int] = {}
        for i, s in enumerate(steps[downloaded_at + 1:], start=downloaded_at + 1):
            if not isinstance(s, dict):
                continue
            run = s.get("run")
            if not isinstance(run, str):
                continue
            from_file = {m.group(1) for m in _RE_ENV_FROM_FILE.finditer(run)}
            for m in _RE_ENV_WRITE.finditer(run):
                env_name, src_var = m.group(1), m.group(2)
                if src_var in from_file or env_name in from_file:
                    tainted[env_name] = i
        if not tainted:
            continue

        # A later run: block that interpolates one of those env values.
        for i, s in enumerate(steps):
            if not isinstance(s, dict):
                continue
            run = s.get("run")
            if not isinstance(run, str):
                continue
            for m in _RE_ENV_INTERP.finditer(run):
                name = m.group(1)
                src = tainted.get(name)
                if src is None or i <= src:
                    continue
                gates = resolve_job_gates(jobs, job_name)
                blocking = gates & BLOCKING_GATES
                sev = "HIGH"
                adjusted = "SUPPRESSED" if blocking else "HIGH"
                findings.append({
                    "repo": full_name,
                    "workflow": filename,
                    "class": "poisoned_env_chain",
                    "severity": sev,
                    "severity_after_hardening": adjusted,
                    "confidence": "medium",
                    "line": v1.find_line_by_regex(
                        content, re.compile(re.escape(m.group(0)))),
                    "job": job_name,
                    "gates": sorted(gates),
                    "hardening": sorted(blocking),
                    "exploitable": not blocking,
                    "triage": (
                        f"job gated by {sorted(blocking)}" if blocking else
                        "privileged trigger, artifact contents are not trusted"),
                    "detail": (
                        f"Job '{job_name}' downloads an artifact, lifts "
                        f"'{name}' out of the downloaded tree into $GITHUB_ENV "
                        f"(step {src}), then interpolates ${{{{ env.{name} }}}} "
                        f"into a run: script (step {i}). If the artifact was "
                        f"produced by a fork pull request, its contents are "
                        f"attacker-controlled and this is command injection in "
                        f"the base-repository context."),
                    "remediation": (
                        "Treat everything inside a downloaded artifact as "
                        "untrusted input. Validate the value against an "
                        "allowlist before writing it to $GITHUB_ENV, and "
                        "reference it as a quoted shell variable rather than "
                        "interpolating ${{ env.NAME }} into the script text."),
                })
                break
    return findings
