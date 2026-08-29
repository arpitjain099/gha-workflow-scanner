#!/usr/bin/env python3
"""Run scan_workflow_vulns_v2 over the cached corpus and write one consolidated report.

Reads workflow bodies from ./cache instead of the GitHub API, so the scan is
reproducible and costs no rate-limit budget.
"""
import json, os, sys, time
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
CACHE = os.environ.get("CORPUS_CACHE", os.path.join(HERE, "cache"))
sys.path.insert(0, HERE)

import scan_workflow_vulns as v1
import scan_workflow_vulns_v3 as v3


def cache_dir(full_name):
    return os.path.join(CACHE, full_name.replace("/", "__"))


def list_workflow_files(full_name):
    m = os.path.join(cache_dir(full_name), "_manifest.json")
    if not os.path.exists(m):
        return None
    return json.load(open(m)).get("files") or None


def fetch_workflow_content(full_name, filename):
    p = os.path.join(cache_dir(full_name), filename)
    if not os.path.exists(p):
        return None
    with open(p, "rb") as f:
        return f.read().decode("utf-8", errors="replace")


v1.list_workflow_files = list_workflow_files
v1.fetch_workflow_content = fetch_workflow_content


def main():
    repos = json.load(open(os.environ.get("CORPUS_REPOS", os.path.join(HERE, "corpus_repos.json"))))
    org_of = {r["full_name"]: r["org"] for r in repos}
    findings, scanned, with_wf = [], 0, 0
    t0 = time.time()
    for i, r in enumerate(repos, 1):
        fn = r["full_name"]
        try:
            fs = v3.scan_repo_v3(fn)
        except Exception as e:
            print(f"ERROR {fn}: {e}", file=sys.stderr)
            continue
        scanned += 1
        if list_workflow_files(fn):
            with_wf += 1
        for f in fs:
            f["org"] = org_of.get(fn, fn.split("/")[0])
        findings.extend(fs)
        if i % 250 == 0:
            print(f"  {i}/{len(repos)}  {len(findings)} findings  {time.time()-t0:.0f}s",
                  file=sys.stderr, flush=True)

    raw = Counter(f["severity"] for f in findings)
    adj = Counter(f["severity_after_hardening"] for f in findings)
    klass = Counter(f["class"] for f in findings)
    exploitable = [f for f in findings if f.get("exploitable")]
    report = {
        "corpus": "top-100 open-source orgs, most-recently-pushed public repos",
        "scan_date": time.strftime("%Y-%m-%d"),
        "scanner_version": "v3 (gate model + trigger reachability)",
        "repos_in_corpus": len(repos),
        "repos_scanned": scanned,
        "repos_with_workflows": with_wf,
        "total_findings": len(findings),
        "summary_raw": dict(raw),
        "summary_after_hardening": dict(adj),
        "class_breakdown": dict(klass),
        "exploitable_count": len(exploitable),
        "findings": findings,
    }
    out = os.path.join(HERE, "corpus_vuln_scan_v3.json")
    json.dump(report, open(out, "w"), indent=1)
    print(json.dumps({k: v for k, v in report.items() if k != "findings"}, indent=1))
    print(f"wrote {out}", file=sys.stderr)


if __name__ == "__main__":
    main()
