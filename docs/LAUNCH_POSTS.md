# WorkflowGuard launch posts

Drafts only. Publish these yourself from your own accounts. Do not buy, trade, or ask for fake stars — genuine adoption is the goal.

## X / Twitter thread

**1/7**

Your CI workflow is production code with a write token.

But most reviews only ask: “does the YAML parse?”

I built WorkflowGuard to ask the harder question: can this workflow be trusted with secrets?

Offline, one dependency, browser checker included. 🧵

**2/7**

Supply chain first.

`uses: some/action@v1` is a movable tag. The code behind it can change after your review.

WorkflowGuard flags remote actions not pinned to a 40-character commit SHA.

**3/7**

Token scope.

`permissions: write-all` gives every job every scope.

WorkflowGuard also flags `read-all` and granular `*: write` scopes that deserve a second look.

**4/7**

The incidents people remember are injection and pwn-request.

- issue titles / PR bodies / branch names inside `run:` → script injection
- `pull_request_target` checking out PR head → untrusted code with a write-capable token

Both are errors with exact line numbers.

**5/7**

Also catches the quiet stuff:

- hardcoded values under `TOKEN`, `SECRET`, `PASSWORD`, `API_KEY`
- `curl … | bash` installs
- `::set-output` deprecations
- missing or excessive `timeout-minutes`
- long artifact retention
- unknown `needs` jobs and empty jobs

**6/7**

Try it without installing anything:

Browser checker: https://priyanshkk.github.io/workflowguard/

CLI demo, offline:

```bash
workflowguard --demo
```

Score: 14/100 for the bundled risky workflow. Six errors, six warnings, two info findings.

**7/7**

Repo + CI setup: https://github.com/priyanshkk/workflowguard

MIT licensed. 24 tests. Python 3.10–3.12. One runtime dependency (`PyYAML`). No telemetry.

If you review GitHub Actions, run it once on your repo. A star helps others find it; a false-positive report helps more.

## Show HN

**Title:** Show HN: WorkflowGuard – offline GitHub Actions linter for supply chain and token risk

**Body:**

Hi HN,

I built WorkflowGuard because `actionlint` answers “is this workflow valid?” but I kept needing a second answer: “is this workflow safe to run with a write token and production secrets?”

WorkflowGuard is a Python CLI and a matching browser checker that focus on deployment risk:

- remote actions not pinned to a 40-character commit SHA;
- `write-all`, `read-all`, and unnecessary granular write scopes;
- untrusted GitHub contexts interpolated into `run:` scripts;
- `pull_request_target` checking out PR head (pwn-request pattern);
- literal values under secret-like keys;
- `curl | bash` remote installs and deprecated `::set-output`;
- missing or excessive `timeout-minutes`, long artifact retention;
- unknown `needs` dependencies and jobs with no steps.

Findings use stable IDs (`WG001`–`WG012`) with file, job and line number, plus a score and JSON output for CI gates. It runs fully offline with one runtime dependency (`PyYAML`) and no telemetry.

Links:

- Repo: https://github.com/priyanshkk/workflowguard
- Live checker: https://priyanshkk.github.io/workflowguard/

Quick check:

```bash
python -m pip install "git+https://github.com/priyanshkk/workflowguard.git"
workflowguard .github/workflows --fail-on warning
```

The bundled `--demo` workflow scores 14/100 and is useful for seeing every rule at once.

This is intentionally not an actionlint clone — syntax validation is already well covered. I would especially like feedback on false positives from real workflows, and on which rules deserve severity changes.

## Reddit — r/devops / r/DevOpsSecurity

**Title:** I built an offline CI linter that checks Actions for pinning, token scope and pwn-request patterns

**Body:**

I was reviewing a release workflow and noticed that the YAML was valid, the job passed, and yet it had `permissions: write-all`, three unpinned actions, and an issue title interpolated into a shell command.

So I made WorkflowGuard: a small Python CLI + browser checker for the security and cost decisions that are easy to miss in review.

It flags:

- movable action tags instead of 40-char SHAs
- broad token permissions
- untrusted context inside `run:`
- `pull_request_target` checking out PR head
- hardcoded secret-like values
- `curl | bash` installs and deprecated workflow commands
- missing/excessive timeouts and long artifact retention
- unknown `needs` jobs and empty jobs

It is offline, MIT licensed, has one runtime dependency (`PyYAML`), 24 tests, and a JSON report mode for CI.

Repo: https://github.com/priyanshkk/workflowguard
Live checker: https://priyanshkk.github.io/workflowguard/

I am not claiming it replaces actionlint — it is a second pass for risk. Curious what other teams consider “must flag” before allowing a workflow to run with write permissions.

## LinkedIn

**Post:**

Most CI reviews stop at “the YAML parses.”

I wanted a second question: “Can this workflow be trusted with a write token and production secrets?”

So I built WorkflowGuard — an offline GitHub Actions linter that catches:

• actions pinned to movable tags instead of commit SHAs
• `write-all` and overly broad token scopes
• untrusted issue/PR context inside shell scripts
• `pull_request_target` checkout of PR code
• hardcoded secret-like values
• costly timeouts and long artifact retention

It runs locally, has a browser checker, emits JSON for CI, and is MIT licensed.

Repo: https://github.com/priyanshkk/workflowguard
Live checker: https://priyanshkk.github.io/workflowguard/

If you maintain GitHub Actions, try `workflowguard --demo` once. Feedback on real-world false positives is genuinely welcome.

## dev.to outline

**Title:** Your GitHub Actions YAML Is Valid. Is It Safe?

**Tags:** `githubactions`, `devops`, `security`, `python`, `opensource`

1. Open with the gap: syntax checkers answer validity, not trust.
2. Show the bundled risky workflow and its 14/100 score.
3. Walk through five incident classes with minimal YAML snippets:
   - movable tag supply chain;
   - `write-all` blast radius;
   - issue-title shell injection;
   - `pull_request_target` pwn-request;
   - hardcoded token in env.
4. Explain stable rule IDs and why line numbers matter in review.
5. Show the JSON output and a CI gate with `--fail-on warning`.
6. Compare honestly with `actionlint`: complementary, not a replacement.
7. Close with the repo, live checker and an invitation to report false positives.

## Star-growth checklist (no fake stars)

- [ ] Publish one channel at a time; keep the claim in every post factual and demo-driven.
- [ ] Pin WorkflowGuard on the GitHub profile (max six pins; swap deliberately).
- [ ] Add WorkflowGuard as the featured card in the portfolio and profile README.
- [ ] Submit `https://priyanshkk.github.io/workflowguard/sitemap.xml` in Google Search Console and Bing Webmaster Tools when the user's verified accounts are available.
- [ ] Answer every issue and discussion quickly; turn good bug reports into tests.
- [ ] Add a short demo GIF to the README once the CLI output is final.
- [ ] Share a real before/after workflow audit, with secrets removed, as a second post.
- [ ] Do not buy or trade stars. Search indexing and genuine stars take time.
