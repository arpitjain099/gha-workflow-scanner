# Corpus results, August 2026

Everything below comes from one run of `scan_workflow_vulns_v3.py` over a fixed corpus,
on 2026-08-29. The numbers are reproducible with the two scripts in this repo. No figure
here is an estimate.

## Corpus

| | |
|---|---|
| organizations | 99 |
| repositories inventoried | 2608 |
| repositories with at least one workflow | 2025 |
| workflow files parsed | 14482 |

The repository list is the most-recently-pushed public repos of 99 large open-source
organizations, the same inventory used for an earlier least-privilege audit. Archived
repos and forks are excluded at scan time.

To reproduce:

```sh
python3 fetch_corpus.py          # listing via the REST API, bodies from raw.githubusercontent
python3 run_corpus_scan_v3.py    # scans the local cache, no API calls
```

`fetch_corpus.py` writes a cache of every workflow file so the scan itself costs no rate
limit and re-runs are deterministic. The 2608-repo fetch took under six minutes and about
116 MB.

## What the scanner produced

1597 raw findings. Raw severity is the severity of the pattern before any triage.

| class | raw | after triage |
|---|---:|---|
| excessive_token_scope | 1113 | 504 MEDIUM, 609 LOW |
| secret_exfiltration | 249 | 28 MEDIUM, 221 LOW |
| artifact_poisoning | 166 | 166 MEDIUM |
| expression_injection | 38 | 23 MEDIUM, 3 LOW, 12 SUPPRESSED |
| pwn_request | 30 | 1 MEDIUM, 26 LOW, 3 SUPPRESSED |
| poisoned_env_chain | 1 | 1 HIGH |

Raw severity across the whole run was 30 CRITICAL, 39 HIGH, 1528 MEDIUM. After triage:
**0 CRITICAL, 1 HIGH**.

## The part worth reading

The two classes that matter for an outside attacker are `pwn_request` and
`expression_injection`. Between them they produced 68 raw flags. v2 of this scanner rated
41 of those HIGH or CRITICAL. Every one of the 41 was reviewed by hand against the
workflow file, and **none of them was reachable by an external contributor.**

They failed for reasons v2 did not model:

- a maintainer-applied label on the privileged job, sometimes combined with a protected
  `environment:`
- a gate on an upstream job, inherited by everything downstream through `needs:`
- an allowlist of comment-author logins, which cannot be spoofed
- a comparison against a literal `org/repo` rather than against `github.repository`
- a `workflow_run` chain whose upstream workflows only fire on base-repo pushes, so
  `head_branch` is never fork-controlled
- a policy job that computes an authorization decision and exports it as an output, the
  `ok-to-test` shape
- an expression that the workflow's own triggers cannot populate at all, for example
  `github.head_ref` in a `push`-only workflow, where the value is empty
- a `pull_request` trigger, where a fork run gets a read-only token and no secrets, so the
  ceiling is code execution on a throwaway runner rather than secret disclosure

v3 models all of those. That is the entire difference between the two columns above.

## The one finding

Exactly one externally reachable finding came out of 2608 repositories, and the scanner
did not find it. It came out of reading two workflow files side by side. A privileged
`workflow_run` job consumed an artifact that a pull request had produced, lifted a value
out of a file inside that artifact into `$GITHUB_ENV`, and interpolated it into a later
`run:` script. Each hop is unremarkable on its own, which is why no single-step detector
saw it.

It is disclosed privately and unfixed at the time of writing, so the project and the
workflow are not named here. `scan_poisoned_env_chain` in `scan_workflow_vulns_v3.py` was
written afterwards to detect the class, and it finds exactly this one instance in the
corpus.

## What to take from the numbers

A scanner that reports every `pull_request_target` or every interpolated `github.head_ref`
would have handed a security team 68 flags on these two classes, all of them wrong. The
triage layer is not a convenience feature. It is the difference between output that gets
acted on and output that gets ignored.

The second thing is less comfortable. Well-maintained organizations are, on this class,
largely hardened already. If you run this against a corpus like the one above and get a
long list of confirmed criticals, be suspicious of your own tool before you email anyone.
