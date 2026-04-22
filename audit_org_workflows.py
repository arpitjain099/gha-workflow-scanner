"""Phase-2 audit: comprehensive per-workflow permissions check.

For each repo's `.github/workflows/`, fetch every workflow file and classify:
  - already_hardened: contains ANY `permissions:` line (top-level OR per-job)
  - needs_permissions: contains NO `permissions:` line anywhere
  - is_not_workflow: file isn't actually a workflow (e.g., README.md sitting in
    the workflows dir, or a YAML file that lacks `on:` / `jobs:`)

This is more honest than the phase-1 regex which only matched top-level.

Writes <org>_workflow_audit.json and <org>_workflow_audit.md (human-readable).
"""
from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed

HERE = os.path.dirname(os.path.abspath(__file__))

# Any indented or top-level `permissions:` line counts.
ANY_PERMISSIONS_RE = re.compile(r"^[ \t]*permissions[ \t]*:", re.MULTILINE)
# Heuristic for "this YAML is actually a workflow": has on: at top level AND jobs:
LOOKS_LIKE_WORKFLOW_RE = re.compile(r"^on[ \t]*:|^on[ \t]*:[ \t]*\[", re.MULTILINE)
JOBS_RE = re.compile(r"^jobs[ \t]*:", re.MULTILINE)
# Reusable workflows (called by other workflows). Adding permissions to these
# can DROP scopes from caller-grants via intersection — skip from "needs"
# unless caller analysis confirms no regression.
REUSABLE_RE = re.compile(r"^[ \t]*workflow_call[ \t]*:", re.MULTILINE)


def gh_api(path: str):
    p = subprocess.run(["gh", "api", path], capture_output=True, text=True)
    return p.returncode, p.stdout


def fetch_workflow_body(full_name: str, filename: str):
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


def classify_workflow(body: str):
    """Returns ('not_workflow' | 'hardened' | 'reusable' | 'needs_permissions', num_permissions_lines)."""
    if not JOBS_RE.search(body):
        return "not_workflow", 0
    perm_count = len(ANY_PERMISSIONS_RE.findall(body))
    if perm_count > 0:
        return "hardened", perm_count
    # `on: workflow_call` files are reusable workflows. Adding permissions to
    # them intersects with caller-grants — never safe without inspecting callers.
    # Treat as a separate bucket and DO NOT flag as a PR opportunity.
    if REUSABLE_RE.search(body):
        return "reusable", 0
    return "needs_permissions", 0


def audit_repo(full_name: str):
    rc, out = gh_api(f"/repos/{full_name}/contents/.github/workflows")
    if rc != 0 or '"status":"404"' in out:
        return {"full_name": full_name, "no_workflows": True}
    try:
        items = json.loads(out)
    except json.JSONDecodeError:
        return {"full_name": full_name, "error": "list_decode_failed"}
    if not isinstance(items, list):
        return {"full_name": full_name, "error": "list_not_array"}

    workflows = [it["name"] for it in items if it["type"] == "file" and it["name"].endswith((".yml", ".yaml"))]
    needs = []
    hardened = []
    not_workflow = []
    reusable = []
    for f in workflows:
        body = fetch_workflow_body(full_name, f)
        if body is None:
            continue
        kind, _ = classify_workflow(body)
        if kind == "needs_permissions":
            needs.append(f)
        elif kind == "hardened":
            hardened.append(f)
        elif kind == "reusable":
            reusable.append(f)
        else:
            not_workflow.append(f)
    return {
        "full_name": full_name,
        "workflows_total": len(workflows),
        "needs_permissions": needs,
        "hardened": hardened,
        "reusable": reusable,
        "not_workflow": not_workflow,
        "no_workflows": False,
    }


def main():
    if len(sys.argv) != 2:
        print("usage: audit_org_workflows.py <org>", file=sys.stderr)
        sys.exit(2)
    org = sys.argv[1]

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
    candidates = [r for r in repos if not r.get("archived") and not r.get("fork")]
    print(f"auditing {len(candidates)} repos in {org}", file=sys.stderr)

    results = []
    with ThreadPoolExecutor(max_workers=4) as ex:
        futs = {ex.submit(audit_repo, r["full_name"]): r["full_name"] for r in candidates}
        for fut in as_completed(futs):
            res = fut.result()
            results.append(res)
            if res.get("no_workflows"):
                tag = "no-workflows"
            elif res.get("error"):
                tag = f"ERR={res['error']}"
            else:
                tag = (f"needs={len(res['needs_permissions'])} "
                       f"hardened={len(res['hardened'])} "
                       f"reusable={len(res.get('reusable', []))}")
            print(f"  {res['full_name']:<60} {tag}", file=sys.stderr)

    results.sort(key=lambda r: r["full_name"])
    out_json = f"{org}_workflow_audit.json"
    with open(out_json, "w") as f:
        json.dump(results, f, indent=2)
    print(f"\nwrote {out_json}", file=sys.stderr)

    # Human-readable summary
    lines = [f"# {org} workflow audit\n"]
    lines.append("| Repo | Total workflows | Need permissions | Already hardened | Status |")
    lines.append("|------|---:|---:|---:|--------|")
    for r in sorted(results, key=lambda r: -len(r.get("needs_permissions", []))):
        if r.get("no_workflows"):
            lines.append(f"| `{r['full_name']}` | 0 | - | - | no workflows |")
            continue
        if r.get("error"):
            lines.append(f"| `{r['full_name']}` | ? | ? | ? | ERROR: {r['error']} |")
            continue
        n = len(r["needs_permissions"])
        h = len(r["hardened"])
        t = r["workflows_total"]
        status = "✅ opportunity" if n > 0 else "fully hardened"
        lines.append(f"| `{r['full_name']}` | {t} | {n} | {h} | {status} |")
    lines.append("")
    lines.append("## Repos with workflow-permissions opportunity\n")
    for r in sorted(results, key=lambda r: -len(r.get("needs_permissions", []))):
        if r.get("needs_permissions"):
            lines.append(f"### `{r['full_name']}`")
            lines.append("")
            lines.append(f"Needs permissions in {len(r['needs_permissions'])}/{r['workflows_total']} workflows:")
            lines.append("")
            for f in r["needs_permissions"]:
                lines.append(f"- `.github/workflows/{f}`")
            if r["hardened"]:
                lines.append("")
                lines.append(f"Already hardened ({len(r['hardened'])}): {', '.join('`'+f+'`' for f in r['hardened'])}")
            lines.append("")
    out_md = f"{org}_workflow_audit.md"
    with open(out_md, "w") as f:
        f.write("\n".join(lines))
    print(f"wrote {out_md}", file=sys.stderr)


if __name__ == "__main__":
    main()
