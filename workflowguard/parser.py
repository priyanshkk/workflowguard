"""YAML loading tailored to GitHub Actions workflows."""

from __future__ import annotations

from typing import Any

import yaml


class WorkflowParseError(Exception):
    """Raised when a workflow is not a valid YAML mapping."""


class UniqueKeyLoader(yaml.SafeLoader):
    """SafeLoader that rejects duplicate mapping keys with line numbers."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict:
        mapping: dict = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            try:
                duplicate = key in mapping
            except TypeError as exc:  # pragma: no cover - YAML mapping keys must be hashable
                raise WorkflowParseError(f"line {key_node.start_mark.line + 1}: unhashable key") from exc
            if duplicate:
                raise WorkflowParseError(
                    f"line {key_node.start_mark.line + 1}: duplicate key {key!r}"
                )
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


def _normalize_events(value: Any) -> dict[str, dict]:
    if isinstance(value, str):
        return {value: {}}
    if isinstance(value, list):
        return {str(item): {} for item in value if item is not None}
    if isinstance(value, dict):
        return {str(key): item if isinstance(item, dict) else {} for key, item in value.items()}
    return {}


def _normalize_jobs(value: Any) -> dict[str, dict]:
    if not isinstance(value, dict):
        return {}
    jobs: dict[str, dict] = {}
    for name, body in value.items():
        job = dict(body) if isinstance(body, dict) else {}
        steps = job.get("steps")
        job["_steps"] = [step if isinstance(step, dict) else {} for step in steps] if isinstance(steps, list) else []
        jobs[str(name)] = job
    return jobs


def load_workflow(text: str, source: str = "<text>") -> tuple[dict[str, Any], list[str]]:
    """Parse one workflow into a normalized mapping plus non-fatal notes."""
    try:
        data = yaml.load(text, Loader=UniqueKeyLoader) or {}
    except yaml.YAMLError as exc:
        raise WorkflowParseError(str(exc)) from exc
    if not isinstance(data, dict):
        raise WorkflowParseError(f"{source}: workflow must be a YAML mapping")

    notes: list[str] = []
    if True in data:
        # PyYAML follows YAML 1.1, where an unquoted `on:` becomes boolean True.
        value = data.pop(True)
        if "on" in data:
            notes.append("both 'on' and 'true' keys present; the boolean form was merged")
        data["on"] = value

    data["_events"] = _normalize_events(data.get("on"))
    data["_jobs"] = _normalize_jobs(data.get("jobs"))
    return data, notes
