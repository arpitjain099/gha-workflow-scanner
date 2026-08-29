#!/usr/bin/env python3
"""Fetch every .github/workflows file for the corpus into a local cache.

Listing goes through the REST contents API (counts against the 5000/hr budget).
File bodies come from raw.githubusercontent.com, which is not part of that budget.
The cache makes the scan reproducible: re-running the scanner costs no API calls.
"""
import json, os, sys, time, base64
import urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor, as_completed

HERE = os.path.dirname(os.path.abspath(__file__))
CACHE = os.environ.get("CORPUS_CACHE", os.path.join(HERE, "cache"))
TOKEN = os.popen("gh auth token").read().strip()
HDRS = {"Authorization": f"Bearer {TOKEN}", "Accept": "application/vnd.github+json",
        "User-Agent": "gha-workflow-scanner-corpus"}

def get(url, headers=None, retries=3):
    for a in range(retries):
        try:
            req = urllib.request.Request(url, headers=headers or HDRS)
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            if e.code in (403, 429):
                reset = e.headers.get("x-ratelimit-reset")
                wait = 30
                if reset:
                    wait = max(5, min(900, int(reset) - int(time.time()) + 5))
                print(f"  rate limited, sleeping {wait}s", file=sys.stderr)
                time.sleep(wait)
                continue
            return e.code, b""
        except Exception:
            time.sleep(2 * (a + 1))
    return 0, b""

def do_repo(full_name):
    out = {"full_name": full_name, "files": [], "status": "ok"}
    d = os.path.join(CACHE, full_name.replace("/", "__"))
    manifest = os.path.join(d, "_manifest.json")
    if os.path.exists(manifest):
        return json.load(open(manifest))
    code, body = get(f"https://api.github.com/repos/{full_name}/contents/.github/workflows")
    if code != 200:
        out["status"] = f"list-{code}"
        os.makedirs(d, exist_ok=True)
        json.dump(out, open(manifest, "w"))
        return out
    try:
        items = json.loads(body)
    except Exception:
        out["status"] = "list-parse"
        os.makedirs(d, exist_ok=True)
        json.dump(out, open(manifest, "w"))
        return out
    if not isinstance(items, list):
        out["status"] = "list-notdir"
        os.makedirs(d, exist_ok=True)
        json.dump(out, open(manifest, "w"))
        return out
    names = [i["name"] for i in items
             if i.get("type") == "file" and i["name"].endswith((".yml", ".yaml"))]
    os.makedirs(d, exist_ok=True)
    for n in names:
        p = os.path.join(d, n)
        if os.path.exists(p):
            out["files"].append(n); continue
        url = f"https://raw.githubusercontent.com/{full_name}/HEAD/.github/workflows/{n}"
        c, b = get(url, headers={"User-Agent": "gha-workflow-scanner-corpus",
                                 "Authorization": f"Bearer {TOKEN}"})
        if c == 200:
            with open(p, "wb") as f:
                f.write(b)
            out["files"].append(n)
    json.dump(out, open(manifest, "w"))
    return out

def main():
    repos = json.load(open(os.environ.get("CORPUS_REPOS", os.path.join(HERE, "corpus_repos.json"))))
    names = [r["full_name"] for r in repos]
    if len(sys.argv) > 1:
        names = names[: int(sys.argv[1])]
    os.makedirs(CACHE, exist_ok=True)
    done = 0
    t0 = time.time()
    with ThreadPoolExecutor(max_workers=10) as ex:
        futs = {ex.submit(do_repo, n): n for n in names}
        for f in as_completed(futs):
            done += 1
            if done % 100 == 0:
                el = time.time() - t0
                print(f"  {done}/{len(names)} repos  {el:.0f}s elapsed", file=sys.stderr, flush=True)
    print(f"done {done} repos in {time.time()-t0:.0f}s", file=sys.stderr)

if __name__ == "__main__":
    main()
