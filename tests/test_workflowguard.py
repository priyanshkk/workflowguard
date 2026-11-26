from __future__ import annotations

import json
from pathlib import Path

from workflowguard.auditor import audit_paths, audit_text
from workflowguard.cli import main

PIN = "a" * 40

CLEAN = (
    """name: clean
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - uses: actions/checkout@PLACEHOLDER
      - run: echo "${{ github.sha }}"
"""
).replace("PLACEHOLDER", PIN)


def rules(report: dict) -> set[str]:
    return {f["rule"] for f in report["findings"]}


def severities(report: dict, rule: str) -> set[str]:
    return {f["severity"] for f in report["findings"] if f["rule"] == rule}


def write(tmp_path: Path, name: str, text: str) -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def test_clean_workflow_scores_100():
    report = audit_text(CLEAN, "clean.yml")
    assert report["score"] == 100
    assert report["counts"] == {"error": 0, "warning": 0, "info": 0}
    assert report["findings"] == []


def test_yaml_parse_error_is_wg001():
    report = audit_text("jobs: [broken", "bad.yml")
    assert "WG001" in rules(report)
    assert severities(report, "WG001") == {"error"}


def test_duplicate_key_is_wg001():
    report = audit_text("name: x\nname: y\n", "dup.yml")
    assert "WG001" in rules(report)
    assert "duplicate key" in report["findings"][0]["message"]


def test_unpinned_action_is_wg002():
    report = audit_text(CLEAN.replace(PIN, "v4"), "unpinned.yml")
    assert "WG002" in rules(report)
    assert severities(report, "WG002") == {"warning"}


def test_write_all_permissions_is_wg003_error():
    report = audit_text(CLEAN.replace("contents: read", "write-all"), "perms.yml")
    assert "WG003" in rules(report)
    assert "error" in severities(report, "WG003")


def test_read_all_permissions_is_wg003_warning():
    report = audit_text(CLEAN.replace("contents: read", "read-all"), "perms.yml")
    assert severities(report, "WG003") == {"warning"}


def test_granular_write_permission_is_wg003_warning():
    report = audit_text(CLEAN.replace("contents: read", "contents: write"), "perms.yml")
    assert severities(report, "WG003") == {"warning"}


def test_untrusted_context_in_run_is_wg004():
    script = '      - run: echo "${{ github.event.issue.title }}"'
    report = audit_text(CLEAN.replace('      - run: echo "${{ github.sha }}"', script), "inject.yml")
    assert "WG004" in rules(report)
    assert "error" in severities(report, "WG004")


def test_curl_piped_to_shell_is_wg005():
    script = "      - run: curl -sSL https://example.invalid/install.sh | bash"
    report = audit_text(CLEAN.replace('      - run: echo "${{ github.sha }}"', script), "curl.yml")
    assert "WG005" in rules(report)


def test_deprecated_workflow_command_is_wg006():
    script = "      - run: echo ::set-output name=done::true"
    report = audit_text(CLEAN.replace('      - run: echo "${{ github.sha }}"', script), "legacy.yml")
    assert "WG006" in rules(report)


def test_missing_timeout_is_info_and_long_timeout_is_warning():
    missing = audit_text(CLEAN.replace("    timeout-minutes: 20\n", ""), "no-timeout.yml")
    assert severities(missing, "WG007") == {"info"}
    long_job = audit_text(CLEAN.replace("timeout-minutes: 20", "timeout-minutes: 480"), "long.yml")
    assert severities(long_job, "WG007") == {"warning"}


def test_pull_request_target_checkout_is_wg008():
    workflow = (
        """name: pwn
on: pull_request_target
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
"""
    )
    report = audit_text(workflow, "pwn.yml")
    assert "WG008" in rules(report)
    assert "error" in severities(report, "WG008")


def test_hardcoded_secret_is_wg009():
    workflow = CLEAN.replace("    runs-on: ubuntu-latest", "    env:\n      API_TOKEN: literal-token\n    runs-on: ubuntu-latest")
    report = audit_text(workflow, "secret.yml")
    assert "WG009" in rules(report)
    assert "error" in severities(report, "WG009")


def test_secret_expression_is_not_flagged():
    workflow = CLEAN.replace("    runs-on: ubuntu-latest", "    env:\n      API_TOKEN: ${{ secrets.API_TOKEN }}\n    runs-on: ubuntu-latest")
    assert "WG009" not in rules(audit_text(workflow, "secret.yml"))


def test_unknown_need_is_wg010():
    report = audit_text(CLEAN.replace("    runs-on: ubuntu-latest", "    needs: ghost\n    runs-on: ubuntu-latest"), "needs.yml")
    assert "WG010" in rules(report)


def test_job_without_steps_is_wg011():
    without_steps = CLEAN.replace(f"      - uses: actions/checkout@{PIN}\n", "").replace(
        '      - run: echo "${{ github.sha }}"\n', ""
    )
    report = audit_text(without_steps, "nosteps.yml")
    assert "WG011" in rules(report)


def test_long_artifact_retention_is_wg012():
    step = "      - uses: actions/upload-artifact@v4\n        with:\n          retention-days: 365\n"
    report = audit_text(CLEAN + step, "artifact.yml")
    assert "WG012" in rules(report)


def test_audit_paths_reads_yml_and_yaml(tmp_path):
    folder = tmp_path / ".github" / "workflows"
    folder.mkdir(parents=True)
    write(folder, "one.yml", CLEAN)
    write(folder, "two.yaml", CLEAN)
    report = audit_paths([str(folder)])
    assert report["workflows"] == 2
    assert report["score"] == 100


def test_missing_path_reports_error(tmp_path):
    report = audit_paths([str(tmp_path / "missing")])
    assert "WG001" in rules(report)
    assert report["counts"]["error"] == 1


def test_report_is_json_serializable():
    payload = json.dumps(audit_text(DEMO_WORKFLOW_FOR_TEST(), "demo.yml"))
    assert '"WG008"' in payload


def DEMO_WORKFLOW_FOR_TEST() -> str:
    from workflowguard.demo import DEMO_WORKFLOW

    return DEMO_WORKFLOW


def test_cli_demo_default_succeeds(capsys):
    assert main(["--demo"]) == 0
    output = capsys.readouterr().out
    assert "WG008" in output
    assert "Score" in output


def test_cli_fail_on_warning(tmp_path, capsys):
    workflow = CLEAN.replace(PIN, "v4")
    path = write(tmp_path, "warn.yml", workflow)
    assert main([str(path), "--fail-on", "warning"]) == 1
    capsys.readouterr()


def test_cli_quiet_suppresses_output(tmp_path, capsys):
    path = write(tmp_path, "warn.yml", CLEAN.replace(PIN, "v4"))
    assert main([str(path), "--quiet"]) == 0
    assert capsys.readouterr().out == ""


def test_cli_json_output(tmp_path, capsys):
    path = write(tmp_path, "clean.yml", CLEAN)
    assert main([str(path), "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["score"] == 100
    assert payload["findings"] == []
