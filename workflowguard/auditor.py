"""Rules and scoring for WorkflowGuard."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Iterable

from .models import Finding
from .parser import WorkflowParseError, load_workflow

SEVERITY_PENALTY = {"error": 10, "warning": 4, "info": 1}
SEVERITY_ORDER = {"error": 0, "warning": 1, "info": 2}
SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
UNTRUSTED_RE = re.compile(
    r"\$\{\{\s*(?:github\.event\.(?:issue|pull_request|comment|review|head_commit|sender|actor|ref)|github\.(?:actor|head_ref|ref))[^}]*\}\}",
    re.IGNORECASE,
)
PIPE_SHELL_RE = re.compile(r"\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba|z|k|da)?sh\b", re.IGNORECASE)
DEPRECATED_RE = re.compile(r"::(set-output|save-state)\b", re.IGNORECASE)
SECRET_KEY_RE = re.compile(r"(TOKEN|SECRET|PASSWORD|API_KEY|APIKEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIAL)", re.IGNORECASE)
LINE_RE = re.compile(r"line (\d+)")


def _line_of(text: str, needle: Any, default: int = 1) -> int:
    value = str(needle).strip() if needle is not None else ""
    if value:
        for number, line in enumerate(text.splitlines(), start=1):
            if value in line:
                return number
    return default


def _add(findings: list[Finding], rule: str, severity: str, file: str, job: str, line: int, message: str) -> None:
    findings.append(Finding(rule=rule, severity=severity, file=file, job=job, line=line, message=message))


def _summarize(findings: list[Finding], files: list[str], jobs: int) -> dict[str, Any]:
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.rule, f.file, f.line, f.message))
    counts = {severity: sum(1 for f in findings if f.severity == severity) for severity in SEVERITY_PENALTY}
    score = max(0, 100 - sum(SEVERITY_PENALTY[f.severity] for f in findings))
    return {
        "files": files,
        "workflows": len(files),
        "jobs": jobs,
        "score": score,
        "counts": counts,
        "findings": [f.as_dict() for f in findings],
    }


def _check_secret_env(env: Any, file: str, job: str, text: str, findings: list[Finding]) -> None:
    if not isinstance(env, dict):
        return
    for key, value in env.items():
        if not SECRET_KEY_RE.search(str(key)):
            continue
        raw = str(value).strip()
        if not raw or raw.startswith("${{") or raw.startswith("$") or raw.upper() in {"NULL", "NONE", "TRUE", "FALSE"}:
            continue
        _add(
            findings,
            "WG009",
            "error",
            file,
            job,
            _line_of(text, f"{key}:", _line_of(text, job or "env:")),
            f"Secret-like key '{key}' has a literal value; use GitHub secrets or OIDC instead.",
        )


def _check_permissions(data: dict[str, Any], file: str, text: str, findings: list[Finding]) -> None:
    permissions = data.get("permissions")
    if permissions is None:
        _add(findings, "WG003", "warning", file, "-", 1, "No explicit permissions block; default GITHUB_TOKEN scopes may be broader than needed.")
        return
    if isinstance(permissions, str):
        value = permissions.lower()
        if value == "write-all":
            _add(findings, "WG003", "error", file, "-", _line_of(text, "permissions: write-all"), "permissions: write-all grants every scope to every job.")
        elif value == "read-all":
            _add(findings, "WG003", "warning", file, "-", _line_of(text, "permissions: read-all"), "permissions: read-all is broader than a scoped contents: read policy.")
        return
    if isinstance(permissions, dict):
        for scope, access in permissions.items():
            if str(access).lower() == "write":
                _add(
                    findings,
                    "WG003",
                    "warning",
                    file,
                    "-",
                    _line_of(text, f"{scope}:", _line_of(text, "permissions:")),
                    f"Permission '{scope}' is write-scoped; confirm every job in this workflow needs it.",
                )


def _check_step(step: dict[str, Any], file: str, job: str, text: str, findings: list[Finding]) -> None:
    uses = step.get("uses")
    if uses is not None:
        raw_uses = str(uses)
        ref = raw_uses.split("@", 1)[1] if "@" in raw_uses else ""
        if not raw_uses.startswith(("./", "docker://")) and not SHA_RE.fullmatch(ref):
            _add(
                findings,
                "WG002",
                "warning",
                file,
                job,
                _line_of(text, f"uses: {raw_uses}"),
                f"Action '{raw_uses}' is not pinned to a 40-character commit SHA; a moved tag can change code silently.",
            )

    run = step.get("run")
    if run is not None:
        script = str(run)
        injection = UNTRUSTED_RE.search(script)
        if injection:
            _add(
                findings,
                "WG004",
                "error",
                file,
                job,
                _line_of(text, injection.group(0)),
                f"Untrusted context {injection.group(0)} is interpolated into a shell script.",
            )
        pipe = PIPE_SHELL_RE.search(script)
        if pipe:
            _add(
                findings,
                "WG005",
                "error",
                file,
                job,
                _line_of(text, pipe.group(0)[:40]),
                "Remote install script is piped directly into a shell; pin and verify the download instead.",
            )
        deprecated = DEPRECATED_RE.search(script)
        if deprecated:
            _add(
                findings,
                "WG006",
                "warning",
                file,
                job,
                _line_of(text, deprecated.group(0)),
                f"Deprecated workflow command '{deprecated.group(0)}' should be replaced with GITHUB_OUTPUT or GITHUB_STATE.",
            )

    step_env = step.get("env")
    _check_secret_env(step_env, file, job, text, findings)

    with_block = step.get("with")
    with_dict = with_block if isinstance(with_block, dict) else {}
    upload_uses = str(uses or "")
    if upload_uses.startswith("actions/upload-artifact"):
        retention = with_dict.get("retention-days", 90)
        try:
            days = int(retention)
        except (TypeError, ValueError):
            days = 90
        if days > 90:
            _add(
                findings,
                "WG012",
                "warning",
                file,
                job,
                _line_of(text, "retention-days:", _line_of(text, f"uses: {upload_uses}")),
                f"Artifact retention of {days} days exceeds the 90-day default; shorten it to reduce stored data.",
            )


def audit_text(text: str, name: str = "<text>") -> dict[str, Any]:
    """Audit one workflow's text and return a JSON-serialisable report."""
    try:
        data, notes = load_workflow(text, name)
    except WorkflowParseError as exc:
        message = str(exc)
        match = LINE_RE.search(message)
        line = int(match.group(1)) if match else 1
        _finding = Finding("WG001", "error", name, "-", line, f"YAML parse error: {message}")
        return _summarize([_finding], [name], 0)

    findings: list[Finding] = []
    for note in notes:
        _add(findings, "WG001", "warning", name, "-", 1, note)

    _check_permissions(data, name, text, findings)
    _check_secret_env(data.get("env"), name, "-", text, findings)

    events = data["_events"]
    jobs: dict[str, dict] = data["_jobs"]

    for job_name, job in jobs.items():
        job_line = _line_of(text, f"{job_name}:")

        timeout = job.get("timeout-minutes")
        timeout_line = _line_of(text, "timeout-minutes:", job_line)
        if timeout is None:
            _add(findings, "WG007", "info", name, job_name, job_line, "No timeout-minutes; a stuck job can run for the repository default.")
        else:
            try:
                minutes = int(str(timeout))
            except (TypeError, ValueError):
                _add(findings, "WG007", "warning", name, job_name, timeout_line, "timeout-minutes is not an integer.")
            else:
                if minutes > 120:
                    _add(findings, "WG007", "warning", name, job_name, timeout_line, f"timeout-minutes of {minutes} is unusually long; cap long-running jobs.")

        needs = job.get("needs")
        if isinstance(needs, str):
            dependencies = [needs]
        elif isinstance(needs, list):
            dependencies = [str(item) for item in needs]
        elif isinstance(needs, dict):
            dependencies = [str(item) for item in needs]
        else:
            dependencies = []
        for dependency in dependencies:
            if dependency not in jobs:
                _add(
                    findings,
                    "WG010",
                    "error",
                    name,
                    job_name,
                    _line_of(text, f"needs: {dependency}", job_line),
                    f"Job depends on unknown job '{dependency}'.",
                )

        steps: list[dict] = job["_steps"]
        if not steps:
            _add(findings, "WG011", "warning", name, job_name, job_line, "Job has no steps; it will not perform any work.")

        _check_secret_env(job.get("env"), name, job_name, text, findings)
        for step in steps:
            _check_step(step, name, job_name, text, findings)

        if "pull_request_target" in events:
            for step in steps:
                uses = str(step.get("uses") or "")
                with_block = step.get("with")
                with_dict = with_block if isinstance(with_block, dict) else {}
                ref = str(with_dict.get("ref") or "")
                if uses.startswith("actions/checkout") and ("head" in ref.lower() or "pull_request" in ref.lower()):
                    _add(
                        findings,
                        "WG008",
                        "error",
                        name,
                        job_name,
                        _line_of(text, f"ref: {ref}", _line_of(text, f"uses: {uses}")),
                        "pull_request_target is checking out untrusted PR code with a write-capable token.",
                    )

    return _summarize(findings, [name], len(jobs))


def audit_paths(paths: Iterable[str] | None = None, max_files: int = 200) -> dict[str, Any]:
    """Audit workflow files from folders or explicit file paths."""
    candidates: list[Path] = []
    findings: list[Finding] = []

    for raw in paths if paths is not None else [".github/workflows"]:
        path = Path(raw).expanduser()
        if path.is_file():
            candidates.append(path)
        elif path.is_dir():
            candidates.extend(sorted(path.glob("*.yml")))
            candidates.extend(sorted(path.glob("*.yaml")))
        else:
            _add(findings, "WG001", "error", str(path), "-", 1, f"Path not found: {path}")

    seen: set[Path] = set()
    unique: list[Path] = []
    for path in candidates:
        resolved = path.resolve()
        if resolved not in seen:
            seen.add(resolved)
            unique.append(path)

    if not unique and not findings:
        _add(findings, "WG001", "warning", "-", "-", 1, "No workflow files found (.yml or .yaml).")

    scanned = unique[:max_files]
    if len(unique) > max_files:
        _add(findings, "WG001", "info", "-", "-", 1, f"Scanned {max_files} of {len(unique)} workflow files; raise --max-files to audit more.")

    jobs = 0
    for path in scanned:
        text = path.read_text(encoding="utf-8", errors="replace")
        report = audit_text(text, str(path))
        jobs += int(report["jobs"])
        for item in report["findings"]:
            findings.append(Finding(**item))

    return _summarize(findings, [str(path) for path in scanned], jobs)
