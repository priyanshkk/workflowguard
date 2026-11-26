# Contributing to WorkflowGuard

Thanks for helping make CI safer. WorkflowGuard is a security tool, so precision and stable rule IDs matter more than cleverness.

## Setup

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
python -m pytest
```

Python 3.10, 3.11 and 3.12 are checked in CI. Runtime dependencies are kept to `PyYAML`; please do not add another without a clear need.

## Ground rules

- Add a test for every new rule or changed heuristic.
- Keep `WG001`–`WG012` meanings stable. Add a new ID for a new idea.
- Never print secret values in findings — name the key, not the literal.
- Findings must include a file, job and line number when they can be determined.
- Mirror new core rules in `docs/index.html` so the browser checker stays honest.
- No TODOs, placeholders, or commented-out code in merged pull requests.

## Adding a rule

1. Pick the next `WG0xx` ID and document its severity in `README.md`.
2. Implement it in `workflowguard/auditor.py`.
3. Add a minimal workflow fixture and assertion in `tests/test_workflowguard.py`.
4. Mirror it in the browser checker when it can be detected from text.
5. Run the suite and both example checks:

```bash
python -m pytest
python -m workflowguard examples/workflows/clean.yml --fail-on warning
python -m workflowguard examples/workflows/bad.yml --quiet
```

## Pull requests

- Keep one idea per PR.
- Explain the real workflow failure or attack the rule prevents.
- Paste the command you ran and the exact result.
- Include a false-positive example if the rule could be noisy; reviewers will ask.

Bug reports should include the smallest workflow that reproduces the issue, the CLI command, the Python version, the expected rule ID and the actual output. Remove real secrets before pasting files.
