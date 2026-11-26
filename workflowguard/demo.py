"""Deterministic vulnerable workflow used by ``workflowguard --demo``."""

DEMO_WORKFLOW = """name: demo-risky-release
on:
  push:
    branches: [main]
  pull_request_target:

permissions: write-all

jobs:
  build:
    runs-on: ubuntu-latest
    env:
      API_TOKEN: hardcoded-token-value
    steps:
      - name: Checkout PR head
        uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - name: Third-party action
        uses: awesome/action@v1
      - name: Echo issue title
        run: echo "${{ github.event.issue.title }}"
      - name: Install tool
        run: curl -sSL https://example.invalid/install.sh | bash
      - name: Legacy output
        run: echo ::set-output name=done::true
      - name: Upload logs
        uses: actions/upload-artifact@v4
        with:
          name: logs
          path: logs/
          retention-days: 365

  verify:
    needs: does-not-exist
    runs-on: ubuntu-latest
"""

DEMO_NAME = "<demo>"
