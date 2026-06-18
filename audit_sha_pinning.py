"""SHA-pinning audit for GitHub Actions workflows.

Finds third-party GitHub Actions that use mutable tags (e.g. @v3, @main)
instead of full commit SHAs. SHA-pinning is the OpenSSF Scorecard
"Pinned-Dependencies" check and the exact vector exploited in
CVE-2025-30066 (tj-actions/changed-files).

Usage:
    python3 audit_sha_pinning.py <org>

Reads the top-30 repo inventory from top30/<org>.json (same format used
by audit_org_workflows.py). Outputs:
    <org>_sha_audit.json   -- machine-readable report
    <org>_sha_audit.md     -- human-readable summary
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

HERE = os.path.dirname(os.path.abspath(__file__))

# ---------------------------------------------------------------------------
# GitHub first-party actions (lower risk to leave tag-pinned)
# ---------------------------------------------------------------------------
FIRST_PARTY_PREFIXES = frozenset([
    "actions/checkout",
    "actions/setup-python",
    "actions/setup-node",
    "actions/setup-java",
    "actions/setup-go",
    "actions/setup-dotnet",
    "actions/upload-artifact",
    "actions/download-artifact",
    "actions/cache",
    "actions/github-script",
    "actions/stale",
    "actions/labeler",
    "actions/create-release",
    "actions/delete-package-versions",
    "github/codeql-action",
])

# Full 40-char hex SHA
SHA_RE = re.compile(r"^[0-9a-f]{40}$")

# Matches `uses: owner/repo@ref` or `uses: owner/repo/path@ref`
# Captures: (owner/repo[/path...]), (ref)
USES_RE = re.compile(
    r"^\s*-?\s*uses\s*:\s*(['\"]?)([^@'\"#\s]+)@([^'\"#\s]+)\1",
    re.MULTILINE,
)

# Reusable workflow pattern: org/repo/.github/workflows/file.yml@ref
REUSABLE_WORKFLOW_RE = re.compile(r"^[^/]+/[^/]+/\.github/workflows/.+\.ya?ml$")

# Rate-limit retry config
MAX_RETRIES = 3
RETRY_BACKOFF = [5, 15, 30]


# ---------------------------------------------------------------------------
# GitHub API helpers
# ---------------------------------------------------------------------------
def gh_api(path: str, retries: int = MAX_RETRIES) -> tuple[int, str]:
    """Call `gh api <path>` with retry on rate-limit (403/429)."""
    for attempt in range(retries + 1):
        p = subprocess.run(
            ["gh", "api", path],
            capture_output=True, text=True,
        )
        if p.returncode == 0:
            return 0, p.stdout
        # Check for rate-limit
        stderr_lower = p.stderr.lower()
        if ("rate limit" in stderr_lower
                or "403" in stderr_lower
                or "429" in stderr_lower
                or "secondary rate" in stderr_lower):
            if attempt < retries:
                wait = RETRY_BACKOFF[min(attempt, len(RETRY_BACKOFF) - 1)]
                print(f"    rate-limited on {path}, waiting {wait}s "
                      f"(attempt {attempt + 1}/{retries})", file=sys.stderr)
                time.sleep(wait)
                continue
        return p.returncode, p.stderr
    return p.returncode, p.stderr


def gh_api_json(path: str):
    """gh api call, parse JSON. Returns (dict|list|None, error_str|None)."""
    rc, out = gh_api(path)
    if rc != 0:
        return None, out.strip()
    try:
        return json.loads(out), None
    except json.JSONDecodeError as e:
        return None, str(e)


def fetch_file_content(full_name: str, filepath: str) -> str | None:
    """Fetch a single file's content via the Contents API."""
    data, err = gh_api_json(f"/repos/{full_name}/contents/{filepath}")
    if data is None or not isinstance(data, dict):
        return None
    if data.get("encoding") != "base64":
        return None
    try:
        return base64.b64decode(data["content"]).decode("utf-8", errors="replace")
    except Exception:
        return None


# ---------------------------------------------------------------------------
# SHA resolution for tags
# ---------------------------------------------------------------------------
_sha_cache: dict[str, str | None] = {}


def resolve_tag_sha(owner_repo: str, tag: str) -> str | None:
    """Resolve a tag to its commit SHA. Handles both lightweight and
    annotated tags. Caches results."""
    cache_key = f"{owner_repo}@{tag}"
    if cache_key in _sha_cache:
        return _sha_cache[cache_key]

    # Try refs/tags/<tag> first
    data, err = gh_api_json(f"/repos/{owner_repo}/git/ref/tags/{tag}")
    if data and isinstance(data, dict) and "object" in data:
        obj = data["object"]
        sha = obj.get("sha")
        # If it's an annotated tag, dereference to the commit
        if obj.get("type") == "tag" and sha:
            tag_data, _ = gh_api_json(f"/repos/{owner_repo}/git/tags/{sha}")
            if tag_data and isinstance(tag_data, dict):
                sha = tag_data.get("object", {}).get("sha", sha)
        _sha_cache[cache_key] = sha
        return sha

    # Fallback: try as a branch
    data, err = gh_api_json(f"/repos/{owner_repo}/git/ref/heads/{tag}")
    if data and isinstance(data, dict) and "object" in data:
        sha = data["object"].get("sha")
        _sha_cache[cache_key] = sha
        return sha

    _sha_cache[cache_key] = None
    return None


# ---------------------------------------------------------------------------
# Action classification
# ---------------------------------------------------------------------------
def is_first_party(action_path: str) -> bool:
    """Check if an action is a GitHub first-party action."""
    # Normalize: strip sub-paths for matching
    # e.g. "github/codeql-action/init" -> "github/codeql-action"
    parts = action_path.split("/")
    if len(parts) >= 2:
        base = f"{parts[0]}/{parts[1]}"
        return base in FIRST_PARTY_PREFIXES
    return False


def is_same_org(action_path: str, org: str) -> bool:
    """Check if the action belongs to the same org being audited."""
    parts = action_path.split("/")
    if parts:
        return parts[0].lower() == org.lower()
    return False


def classify_action(action_path: str, ref: str, org: str) -> dict:
    """Classify a single `uses:` directive."""
    result = {
        "action": action_path,
        "ref": ref,
        "uses": f"{action_path}@{ref}",
    }

    # Local action (./path)
    if action_path.startswith("./") or action_path.startswith(".\\"):
        result["status"] = "local"
        return result

    # Docker reference (docker://)
    if action_path.startswith("docker://"):
        result["status"] = "docker"
        return result

    # Reusable workflow
    if REUSABLE_WORKFLOW_RE.match(action_path):
        result["status"] = "reusable"
        result["pinned"] = bool(SHA_RE.match(ref))
        return result

    # Same-org action (skip from report focus)
    if is_same_org(action_path, org):
        result["status"] = "same_org"
        result["pinned"] = bool(SHA_RE.match(ref))
        return result

    # First-party GitHub action
    first_party = is_first_party(action_path)
    result["first_party"] = first_party

    if SHA_RE.match(ref):
        result["status"] = "pinned"
    else:
        result["status"] = "unpinned"

    return result


# ---------------------------------------------------------------------------
# Per-workflow analysis
# ---------------------------------------------------------------------------
def analyze_workflow(body: str, org: str) -> list[dict]:
    """Parse a workflow body, find all uses: directives, classify each."""
    actions = []
    for match in USES_RE.finditer(body):
        _quote, action_path, ref = match.group(1), match.group(2), match.group(3)
        # Compute line number
        line_num = body[:match.start()].count("\n") + 1

        info = classify_action(action_path, ref, org)
        info["line"] = line_num
        actions.append(info)
    return actions


# ---------------------------------------------------------------------------
# Per-repo audit
# ---------------------------------------------------------------------------
def audit_repo(full_name: str, org: str, resolve_shas: bool = True) -> dict:
    """Audit all workflows in a single repo for SHA-pinning."""
    result = {
        "repo": full_name,
        "workflows": [],
        "unpinned_count": 0,
        "pinned_count": 0,
        "unpinned_third_party_count": 0,
        "first_party_unpinned_count": 0,
        "total_actions": 0,
    }

    # List workflow files
    data, err = gh_api_json(f"/repos/{full_name}/contents/.github/workflows")
    if data is None or not isinstance(data, list):
        result["error"] = err or "no_workflows"
        return result

    workflow_files = [
        it["name"] for it in data
        if it.get("type") == "file" and it["name"].endswith((".yml", ".yaml"))
    ]

    if not workflow_files:
        result["error"] = "no_workflows"
        return result

    for wf_name in workflow_files:
        body = fetch_file_content(full_name, f".github/workflows/{wf_name}")
        if body is None:
            continue

        actions = analyze_workflow(body, org)
        if not actions:
            continue

        wf_result = {
            "file": wf_name,
            "actions": [],
        }

        for act in actions:
            # Skip local and docker
            if act["status"] in ("local", "docker"):
                continue

            entry = {
                "uses": act["uses"],
                "status": act["status"],
                "line": act["line"],
            }

            if act.get("first_party"):
                entry["first_party"] = True

            # Resolve SHA for unpinned third-party actions
            if act["status"] == "unpinned" and resolve_shas:
                parts = act["action"].split("/")
                if len(parts) >= 2:
                    owner_repo = f"{parts[0]}/{parts[1]}"
                    sha = resolve_tag_sha(owner_repo, act["ref"])
                    if sha:
                        entry["resolved_sha"] = sha

            wf_result["actions"].append(entry)

            # Stats
            result["total_actions"] += 1
            if act["status"] == "pinned":
                result["pinned_count"] += 1
            elif act["status"] == "unpinned":
                result["unpinned_count"] += 1
                if act.get("first_party"):
                    result["first_party_unpinned_count"] += 1
                else:
                    result["unpinned_third_party_count"] += 1

        if wf_result["actions"]:
            result["workflows"].append(wf_result)

    # Score (pinned / total, excluding local/docker/same_org)
    total_scoreable = result["pinned_count"] + result["unpinned_count"]
    if total_scoreable > 0:
        pct = round(100 * result["pinned_count"] / total_scoreable)
        result["score"] = f"{pct}%"
    else:
        result["score"] = "N/A"

    return result


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main():
    if len(sys.argv) < 2:
        print("usage: audit_sha_pinning.py <org> [--no-resolve]", file=sys.stderr)
        sys.exit(2)

    org = sys.argv[1]
    resolve_shas = "--no-resolve" not in sys.argv

    inv_path = os.path.join(HERE, "inventory", f"{org}.json")
    if not os.path.exists(inv_path):
        # If no cached inventory, fetch live
        print(f"no cached inventory at {inv_path}, fetching live...",
              file=sys.stderr)
        data, err = gh_api_json(
            f"/orgs/{org}/repos?sort=pushed&direction=desc&per_page=30"
        )
        if data is None:
            print(f"ERROR: could not fetch repos for {org}: {err}",
                  file=sys.stderr)
            sys.exit(1)
        repos = [
            {
                "full_name": r["full_name"],
                "archived": r.get("archived", False),
                "fork": r.get("fork", False),
            }
            for r in data
        ]
    else:
        with open(inv_path) as f:
            repos = json.load(f)

    candidates = [r for r in repos if not r.get("archived") and not r.get("fork")]
    print(f"SHA-pinning audit: {len(candidates)} repos in {org}",
          file=sys.stderr)

    results = []
    # Use 2 workers to stay under rate limits
    with ThreadPoolExecutor(max_workers=2) as ex:
        futs = {
            ex.submit(audit_repo, r["full_name"], org, resolve_shas): r["full_name"]
            for r in candidates
        }
        for fut in as_completed(futs):
            repo_name = futs[fut]
            try:
                res = fut.result()
            except Exception as exc:
                print(f"  ERROR {repo_name}: {exc}", file=sys.stderr)
                results.append({"repo": repo_name, "error": str(exc)})
                continue

            results.append(res)

            if res.get("error"):
                tag = f"err={res['error']}"
            else:
                tag = (f"unpinned_3p={res['unpinned_third_party_count']} "
                       f"unpinned_1p={res['first_party_unpinned_count']} "
                       f"pinned={res['pinned_count']} "
                       f"score={res['score']}")
            print(f"  {res['repo']:<55} {tag}", file=sys.stderr)

    results.sort(key=lambda r: r["repo"])

    # ---- Build output JSON ----
    report = {
        "org": org,
        "audited_repos": len(candidates),
        "repos": results,
        "summary": {
            "total_unpinned_third_party": sum(
                r.get("unpinned_third_party_count", 0) for r in results
            ),
            "total_unpinned_first_party": sum(
                r.get("first_party_unpinned_count", 0) for r in results
            ),
            "total_pinned": sum(r.get("pinned_count", 0) for r in results),
            "total_actions": sum(r.get("total_actions", 0) for r in results),
            "repos_with_unpinned_3p": sum(
                1 for r in results
                if r.get("unpinned_third_party_count", 0) > 0
            ),
        },
    }

    out_json = f"{org}_sha_audit.json"
    with open(out_json, "w") as f:
        json.dump(report, f, indent=2)
    print(f"\nwrote {out_json}", file=sys.stderr)

    # ---- Build human-readable markdown ----
    lines = [f"# {org} - SHA pinning audit\n"]

    s = report["summary"]
    lines.append("## Summary\n")
    lines.append(f"- Repos audited: {report['audited_repos']}")
    lines.append(f"- Repos with unpinned third-party actions: "
                 f"{s['repos_with_unpinned_3p']}")
    lines.append(f"- Total unpinned third-party actions: "
                 f"{s['total_unpinned_third_party']}")
    lines.append(f"- Total unpinned first-party actions: "
                 f"{s['total_unpinned_first_party']}")
    lines.append(f"- Total pinned actions: {s['total_pinned']}")
    lines.append(f"- Total actions analyzed: {s['total_actions']}")
    lines.append("")

    # Sort by unpinned third-party count descending for the detail view
    sorted_repos = sorted(
        results,
        key=lambda r: -r.get("unpinned_third_party_count", 0),
    )

    # Overview table
    lines.append("## Per-repo overview\n")
    lines.append("| Repo | Unpinned 3P | Unpinned 1P | Pinned | Score |")
    lines.append("|------|---:|---:|---:|---:|")
    for r in sorted_repos:
        if r.get("error"):
            lines.append(f"| `{r['repo']}` | - | - | - | {r['error']} |")
            continue
        lines.append(
            f"| `{r['repo']}` "
            f"| {r.get('unpinned_third_party_count', 0)} "
            f"| {r.get('first_party_unpinned_count', 0)} "
            f"| {r.get('pinned_count', 0)} "
            f"| {r.get('score', 'N/A')} |"
        )
    lines.append("")

    # Detailed findings for repos with unpinned third-party actions
    lines.append("## Repos with unpinned third-party actions\n")
    for r in sorted_repos:
        if r.get("unpinned_third_party_count", 0) == 0:
            continue
        lines.append(f"### `{r['repo']}`\n")
        lines.append(f"Score: {r.get('score', 'N/A')} "
                     f"({r.get('pinned_count', 0)} pinned, "
                     f"{r.get('unpinned_count', 0)} unpinned)\n")
        for wf in r.get("workflows", []):
            unpinned_3p = [
                a for a in wf["actions"]
                if a["status"] == "unpinned" and not a.get("first_party")
            ]
            if not unpinned_3p:
                continue
            lines.append(f"**{wf['file']}**:\n")
            for a in unpinned_3p:
                sha_note = ""
                if a.get("resolved_sha"):
                    sha_note = f" (resolved: `{a['resolved_sha'][:12]}...`)"
                lines.append(f"- Line {a['line']}: `{a['uses']}`{sha_note}")
            lines.append("")
        lines.append("")

    out_md = f"{org}_sha_audit.md"
    with open(out_md, "w") as f:
        f.write("\n".join(lines))
    print(f"wrote {out_md}", file=sys.stderr)


if __name__ == "__main__":
    main()
