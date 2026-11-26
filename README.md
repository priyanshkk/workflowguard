# WorkflowGuard

[![CI](https://github.com/priyanshkk/workflowguard/actions/workflows/ci.yml/badge.svg)](https://github.com/priyanshkk/workflowguard/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Live checker](https://img.shields.io/website?url=https%3A%2F%2Fpriyanshkk.github.io%2Fworkflowguard%2F&label=live%20checker)](https://priyanshkk.github.io/workflowguard/)

**Offline GitHub Actions linter for deployment risk.** WorkflowGuard catches mutable action tags, broad tokens, shell injection from untrusted contexts, `pull_request_target` pwn-requests, hardcoded secrets, missing timeouts and expensive artifact retention — before a workflow runs.

It is not another YAML formatter. It answers the question that matters in CI: *can this workflow be trusted with a write token and production secrets?*

No API key. No telemetry. One dependency (`PyYAML`). Python 3.10+.

Try the [browser checker](https://priyanshkk.github.io/workflowguard/) or run the CLI demo.

## Why WorkflowGuard?

`actionlint` is great at syntax and expression validation. WorkflowGuard focuses on the security and cost decisions that reviewers miss:

- **Supply chain** — third-party actions must be pinned to a 40-character commit SHA, not a movable tag.
- **Token scope** — `write-all`, `read-all`, and unnecessary `*: write` scopes are flagged.
- **Untrusted input** — issue titles, PR bodies, branch names and actor names interpolated into `run:` are script injection risks.
- **Pwn-request** — `pull_request_target` checking out the PR head with a write-capable token is a critical pattern.
- **Secrets** — literal values under `TOKEN`, `SECRET`, `PASSWORD`, `API_KEY` and similar keys are errors.
- **CI cost** — missing or excessive `timeout-minutes` and long artifact retention are surfaced.
- **Graph integrity** — unknown `needs` dependencies and jobs without steps are caught.

Every finding has a stable rule ID (`WG001`–`WG012`), a file, a job and a line number.

## Quick start

```bash
git clone https://github.com/priyanshkk/workflowguard.git
cd workflowguard
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

Run the bundled vulnerable workflow demo (offline, exits `0` by default):

```bash
workflowguard --demo
```

Audit your own workflows and fail CI on warnings:

```bash
workflowguard .github/workflows --fail-on warning
```

Emit structured JSON for dashboards:

```bash
workflowguard .github/workflows --format json > workflow-report.json
```

Audit one file:

```bash
workflowguard .github/workflows/release.yml
```

Demo output excerpt:

```text
1 workflow(s) | 2 job(s)
  ERROR WG003  <demo>:7                           permissions: write-all grants every scope to every job.
  ERROR WG004  <demo>:22                          [build] Untrusted context ${{ github.event.issue.title }} is interpolated into a shell script.
  ERROR WG008  <demo>:18                          [build] pull_request_target is checking out untrusted PR code with a write-capable token.
  ERROR WG009  <demo>:13                          [build] Secret-like key 'API_TOKEN' has a literal value; use GitHub secrets or OIDC instead.
  ERROR WG010  <demo>:35                          [verify] Job depends on unknown job 'does-not-exist'.
  WARN  WG002  <demo>:16                          [build] Action 'actions/checkout@v4' is not pinned to a 40-character commit SHA; a moved tag can change code silently.
  WARN  WG012  <demo>:32                          [build] Artifact retention of 365 days exceeds the 90-day default; shorten it to reduce stored data.
  INFO  WG007  <demo>:10                          [build] No timeout-minutes; a stuck job can run for the repository default.
  Score 14/100  |  6 errors, 6 warnings, 2 info
```

## Use in GitHub Actions

```yaml
name: workflow-audit
on: [push, pull_request]

permissions:
  contents: read

jobs:
  workflowguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Install WorkflowGuard
        run: python -m pip install "git+https://github.com/priyanshkk/workflowguard.git"
      - name: Audit workflows
        run: workflowguard .github/workflows --fail-on warning
```

Use `--fail-on error` for a softer gate or `--fail-on never` to collect a JSON report without failing the job.

## CLI reference

```text
usage: workflowguard [-h] [--format {text,json}] [--fail-on {error,warning,never}]
                     [--demo] [--quiet] [--version] [path]
```

| Flag | Meaning |
| --- | --- |
| `path` | Workflow file or folder. Default: `.github/workflows`. |
| `--format` | `text` (default) or `json`. |
| `--fail-on` | Exit `1` at `error` (default), `warning`, or never. |
| `--demo` | Audit a bundled vulnerable workflow; exits `0` unless `--fail-on` is supplied. |
| `--quiet` | Keep the exit code, suppress output. |
| `--version` | Print the package version. |

JSON shape:

```json
{
  "files": ["/repo/.github/workflows/release.yml"],
  "workflows": 1,
  "jobs": 2,
  "score": 100,
  "counts": { "error": 0, "warning": 0, "info": 0 },
  "findings": []
}
```

## Rule catalog

| Rule | Severity | What it catches |
| --- | --- | --- |
| `WG001` | error / warning | Invalid YAML, duplicate keys, missing path, no workflow files. |
| `WG002` | warning | Remote action referenced by a movable tag instead of a 40-character SHA. |
| `WG003` | error / warning | `write-all`, `read-all`, or granular write scopes that may be too broad. |
| `WG004` | error | Untrusted GitHub context interpolated into a shell `run` block. |
| `WG005` | error | `curl`/`wget` output piped directly into `sh` or `bash`. |
| `WG006` | warning | Deprecated `::set-output` and `::save-state` commands. |
| `WG007` | info / warning | Missing `timeout-minutes`, non-numeric value, or a value above 120. |
| `WG008` | error | `pull_request_target` workflow checking out untrusted PR code. |
| `WG009` | error | Literal value assigned to a secret-like environment key. |
| `WG010` | error | Job declares `needs` for a job that does not exist. |
| `WG011` | warning | Job has no steps. |
| `WG012` | warning | Artifact retention above the 90-day default. |

Score starts at `100`; errors remove `10`, warnings `4`, info `1`, with a floor of `0`.

Local `./` actions and `docker://` images are exempt from SHA pinning. Secret expressions such as `${{ secrets.API_TOKEN }}` are never treated as hardcoded secrets.

## Browser checker

The [live checker](https://priyanshkk.github.io/workflowguard/) runs a JavaScript mirror of the core rules with no server. Paste a workflow, press **Run audit**, and inspect the same rule IDs used by the CLI. A risky demo loads on open.

## Development

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
python -m pytest
python -m workflowguard examples/workflows/clean.yml --fail-on warning
python -m workflowguard --demo
```

Module map:

- `workflowguard/parser.py` — YAML loading with duplicate-key detection and `on:` normalization.
- `workflowguard/auditor.py` — rules, line numbers and JSON reports.
- `workflowguard/cli.py` — text rendering and exit codes.
- `workflowguard/demo.py` — deterministic vulnerable workflow.
- `tests/` — one test per behavior and rule.

See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.

## License

[MIT](LICENSE) — Priyanshu Kumar, 2026.
