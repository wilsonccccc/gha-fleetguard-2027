"""Deterministic offline GitHub Actions 2027 CI Sunset & OIDC auditor."""

from __future__ import annotations

from importlib import resources
import json
from pathlib import Path
import re
from typing import Any

from .yaml_ast import YamlNode, parse_yaml_ast

_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_MAJOR_TAG_RE = re.compile(r"^v?(\d+)(?:\.\d+)*$")
_SECRET_REF_RE = re.compile(r"\b(PYPI_API_TOKEN|TWINE_PASSWORD)\b")


def load_rules() -> dict[str, Any]:
    """Load packaged 2027 CI Sunset rules catalog."""
    raw = resources.files("gha_fleetguard_2027").joinpath("rules_2027.json").read_text(encoding="utf-8")
    return json.loads(raw)


RULES: dict[str, Any] = load_rules()


def _finding(
    *,
    rule_id: str,
    severity: str,
    path: str,
    line: int,
    message: str,
    remediation: str = "",
) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "severity": severity,
        "path": path,
        "line": max(1, int(line)),
        "message": message,
        "remediation": remediation,
    }


def _check_runner_value(
    *,
    value: Any,
    line: int,
    path: str,
    context: str,
    rules: dict[str, Any],
) -> list[dict[str, Any]]:
    if not isinstance(value, str):
        return []
    key = value.strip()
    runners = rules["deprecated_runners"]
    if key in runners:
        spec = runners[key]
        return [
            _finding(
                rule_id=spec["rule_id"],
                severity=spec["severity"],
                path=path,
                line=line,
                message=f"Deprecated runner '{key}' in {context} reaches end-of-support on {spec['eos_date']}.",
                remediation=f"Migrate '{key}' to '{spec['replacement']}' or '{spec['alt_replacement']}'.",
            )
        ]
    return []


def _walk_matrix_runners(
    *,
    node: YamlNode,
    path: str,
    job_name: str,
    rules: dict[str, Any],
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if node.kind == "scalar":
        findings.extend(
            _check_runner_value(
                value=node.value,
                line=node.line,
                path=path,
                context=f"jobs.{job_name}.strategy.matrix",
                rules=rules,
            )
        )
    elif node.kind == "seq":
        for item in node.value:
            findings.extend(_walk_matrix_runners(node=item, path=path, job_name=job_name, rules=rules))
    elif node.kind == "map":
        for child in node.value.values():
            findings.extend(_walk_matrix_runners(node=child, path=path, job_name=job_name, rules=rules))
    return findings


def _audit_uses_node(
    *,
    uses_node: YamlNode,
    path: str,
    context: str,
    rules: dict[str, Any],
) -> tuple[list[dict[str, Any]], bool]:
    findings: list[dict[str, Any]] = []
    raw = str(uses_node.value or "").strip()
    if not raw or raw.startswith("./") or raw.startswith("docker://"):
        return findings, False
    if "@" not in raw:
        findings.append(
            _finding(
                rule_id="GHA-PIN-01",
                severity="error",
                path=path,
                line=uses_node.line,
                message=f"Action reference '{raw}' in {context} is missing a 40-char commit SHA pin.",
                remediation="Pin external actions to an immutable 40-character lowercase hex commit SHA.",
            )
        )
        return findings, True

    action_name, ref = raw.rsplit("@", 1)
    is_sha = bool(_HEX40_RE.fullmatch(ref))
    if not is_sha:
        findings.append(
            _finding(
                rule_id="GHA-PIN-01",
                severity="error",
                path=path,
                line=uses_node.line,
                message=f"Unpinned action '{raw}' in {context}; ref '{ref}' is not a 40-char lowercase hex SHA.",
                remediation=f"Pin '{action_name}' to a verified 40-character lowercase hex commit SHA.",
            )
        )

    legacy_spec = rules["node20_legacy_actions"].get(action_name)
    if legacy_spec:
        major: int | None = None
        tag_match = _MAJOR_TAG_RE.fullmatch(ref)
        if tag_match:
            major = int(tag_match.group(1))
        elif is_sha and uses_node.comment:
            cmt_match = _MAJOR_TAG_RE.fullmatch(uses_node.comment.strip())
            if cmt_match:
                major = int(cmt_match.group(1))
        if major is not None and major <= int(legacy_spec["max_legacy_major"]):
            findings.append(
                _finding(
                    rule_id="GHA-NODE24-04",
                    severity=legacy_spec["severity"],
                    path=path,
                    line=uses_node.line,
                    message=f"Action '{action_name}' (v{major}) relies on deprecated Node 20 runtime.",
                    remediation=f"Upgrade '{action_name}' to {legacy_spec['target_major']} (Node 24) and pin its 40-char SHA.",
                )
            )
    return findings, True


def _check_static_secrets(*, node: YamlNode, path: str, rules: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if node.kind == "scalar":
        text = str(node.value or "")
        for match in _SECRET_REF_RE.finditer(text):
            token_name = match.group(1)
            findings.append(
                _finding(
                    rule_id="GHA-OIDC-01",
                    severity="error",
                    path=path,
                    line=node.line,
                    message=f"Static publish credential '{token_name}' detected instead of OIDC Trusted Publishing.",
                    remediation="Replace static tokens with 'permissions: id-token: write' and OIDC trusted publishing.",
                )
            )
    elif node.kind == "seq":
        for item in node.value:
            findings.extend(_check_static_secrets(node=item, path=path, rules=rules))
    elif node.kind == "map":
        for k, child in node.value.items():
            if k in rules["static_secret_tokens"]:
                findings.append(
                    _finding(
                        rule_id="GHA-OIDC-01",
                        severity="error",
                        path=path,
                        line=node.key_lines.get(k, child.line),
                        message=f"Static publish credential key '{k}' detected instead of OIDC Trusted Publishing.",
                        remediation="Remove static PyPI/Twine credentials and configure OIDC 'id-token: write'.",
                    )
                )
            findings.extend(_check_static_secrets(node=child, path=path, rules=rules))
    return findings


def _env_has_node24_opt_in(env_node: YamlNode | None, key_name: str) -> bool:
    if env_node is None or env_node.kind != "map":
        return False
    val_node = env_node.get(key_name)
    if val_node is None or val_node.kind != "scalar":
        return False
    return str(val_node.value).strip().lower() == "true"


def _audit_triggers(*, on_node: YamlNode | None, path: str, rules: dict[str, Any]) -> list[dict[str, Any]]:
    if on_node is None:
        return []
    dangerous = set(rules["dangerous_triggers"])
    findings: list[dict[str, Any]] = []
    if on_node.kind == "scalar":
        val = str(on_node.value or "").strip()
        if val in dangerous:
            findings.append(
                _finding(
                    rule_id="GHA-TRIG-01",
                    severity="error",
                    path=path,
                    line=on_node.line,
                    message=f"Dangerous workflow trigger '{val}' executes untrusted fork context with write/secret exposure.",
                    remediation="Replace with 'pull_request' or split unprivileged build from privileged 'workflow_run'.",
                )
            )
    elif on_node.kind == "seq":
        for item in on_node.value:
            val = str(item.value or "").strip()
            if val in dangerous:
                findings.append(
                    _finding(
                        rule_id="GHA-TRIG-01",
                        severity="error",
                        path=path,
                        line=item.line,
                        message=f"Dangerous workflow trigger '{val}' executes untrusted fork context.",
                        remediation="Replace with 'pull_request' and least-privilege permissions.",
                    )
                )
    elif on_node.kind == "map":
        for trig_name, trig_node in on_node.value.items():
            if trig_name in dangerous:
                findings.append(
                    _finding(
                        rule_id="GHA-TRIG-01",
                        severity="error",
                        path=path,
                        line=on_node.key_lines.get(trig_name, trig_node.line),
                        message=f"Dangerous workflow trigger '{trig_name}' executes untrusted fork context.",
                        remediation="Replace with 'pull_request' and least-privilege permissions.",
                    )
                )
    return findings


def _check_permissions_node(*, perm_node: YamlNode | None, path: str, context: str) -> list[dict[str, Any]]:
    if perm_node is None:
        return []
    if perm_node.kind == "scalar" and str(perm_node.value or "").strip() == "write-all":
        return [
            _finding(
                rule_id="GHA-PERM-02",
                severity="error",
                path=path,
                line=perm_node.line,
                message=f"Overly broad 'permissions: write-all' declared in {context}.",
                remediation="Restrict permissions to explicit minimal scopes such as 'contents: read'.",
            )
        ]
    return []


def audit_workflow_text(
    content: str,
    *,
    path: str = "workflow.yml",
    as_of: str = "2026-12-27",
) -> dict[str, Any]:
    """Audit one GitHub Actions workflow YAML file deterministically offline."""
    rules = RULES
    root = parse_yaml_ast(content)
    findings: list[dict[str, Any]] = []
    if root.kind != "map":
        findings.append(
            _finding(
                rule_id="GHA-YAML-01",
                severity="error",
                path=path,
                line=1,
                message="Workflow root must be a YAML mapping.",
                remediation="Provide a valid GitHub Actions workflow YAML mapping.",
            )
        )
        return _summarize(path=path, kind="workflow", as_of=as_of, findings=findings)

    on_node = root.get("on") or root.get("true")
    findings.extend(_audit_triggers(on_node=on_node, path=path, rules=rules))

    top_perm = root.get("permissions")
    findings.extend(_check_permissions_node(perm_node=top_perm, path=path, context="workflow"))

    top_env = root.get("env")
    node24_key = rules["node24_opt_in_env"]
    top_has_node24 = _env_has_node24_opt_in(top_env, node24_key)
    findings.extend(_check_static_secrets(node=root, path=path, rules=rules))

    jobs_node = root.get("jobs")
    any_external_actions = False
    all_action_jobs_opted_in = True
    if jobs_node is not None and jobs_node.kind == "map":
        for job_name, job_node in jobs_node.value.items():
            if job_node.kind != "map":
                continue
            job_line = jobs_node.key_lines.get(job_name, job_node.line)
            job_perm = job_node.get("permissions")
            findings.extend(_check_permissions_node(perm_node=job_perm, path=path, context=f"jobs.{job_name}"))
            if top_perm is None and job_perm is None:
                findings.append(
                    _finding(
                        rule_id="GHA-PERM-01",
                        severity="error",
                        path=path,
                        line=job_line,
                        message=f"Job '{job_name}' lacks least-privilege 'permissions:' declaration.",
                        remediation="Declare top-level or job-level 'permissions: contents: read'.",
                    )
                )

            timeout_node = job_node.get("timeout-minutes")
            if timeout_node is None:
                findings.append(
                    _finding(
                        rule_id="GHA-TIMEOUT-01",
                        severity="warning",
                        path=path,
                        line=job_line,
                        message=f"Job '{job_name}' is missing 'timeout-minutes'.",
                        remediation="Add 'timeout-minutes: 15' (or appropriate upper bound) to prevent hung runners.",
                    )
                )

            runs_on = job_node.get("runs-on")
            if runs_on is not None:
                if runs_on.kind == "scalar":
                    findings.extend(
                        _check_runner_value(
                            value=runs_on.value,
                            line=runs_on.line,
                            path=path,
                            context=f"jobs.{job_name}.runs-on",
                            rules=rules,
                        )
                    )
                elif runs_on.kind == "seq":
                    for item in runs_on.value:
                        findings.extend(
                            _check_runner_value(
                                value=item.value,
                                line=item.line,
                                path=path,
                                context=f"jobs.{job_name}.runs-on",
                                rules=rules,
                            )
                        )

            strategy = job_node.get("strategy")
            matrix = strategy.get("matrix") if strategy and strategy.kind == "map" else None
            if matrix is not None:
                findings.extend(_walk_matrix_runners(node=matrix, path=path, job_name=job_name, rules=rules))

            job_uses_external = False
            steps = job_node.get("steps")
            if steps is not None and steps.kind == "seq":
                for step in steps.value:
                    if step.kind != "map":
                        continue
                    uses_node = step.get("uses")
                    if uses_node is not None:
                        step_findings, used_ext = _audit_uses_node(
                            uses_node=uses_node,
                            path=path,
                            context=f"jobs.{job_name}.steps",
                            rules=rules,
                        )
                        findings.extend(step_findings)
                        if used_ext:
                            any_external_actions = True
                            job_uses_external = True
            if job_uses_external and not (top_has_node24 or _env_has_node24_opt_in(job_node.get("env"), node24_key)):
                all_action_jobs_opted_in = False

    if any_external_actions and not top_has_node24 and not all_action_jobs_opted_in:
        findings.append(
            _finding(
                rule_id="GHA-NODE24-ENV-01",
                severity="warning",
                path=path,
                line=1,
                message=f"Missing '{node24_key}: \"true\"' explicit Node 24 enforcement for self-hosted/legacy runners.",
                remediation=f"Set '{node24_key}: \"true\"' in workflow env when targeting self-hosted or legacy runners to enforce Node 24.",
            )
        )

    return _summarize(path=path, kind="workflow", as_of=as_of, findings=findings)


def audit_action_text(
    content: str,
    *,
    path: str = "action.yml",
    as_of: str = "2026-12-27",
) -> dict[str, Any]:
    """Audit one GitHub Action manifest (action.yml / action.yaml) deterministically offline."""
    rules = RULES
    root = parse_yaml_ast(content)
    findings: list[dict[str, Any]] = []
    if root.kind != "map":
        findings.append(
            _finding(
                rule_id="GHA-YAML-01",
                severity="error",
                path=path,
                line=1,
                message="Action manifest root must be a YAML mapping.",
                remediation="Provide a valid action.yml YAML mapping.",
            )
        )
        return _summarize(path=path, kind="action", as_of=as_of, findings=findings)

    desc_node = root.get("description")
    max_desc = int(rules["marketplace_description_max_chars"])
    if desc_node is None or not str(desc_node.value or "").strip():
        findings.append(
            _finding(
                rule_id="GHA-DESC-01",
                severity="error",
                path=path,
                line=1,
                message="Action manifest is missing a 'description' field.",
                remediation=f"Add a concise description under 125 characters (1..{max_desc} chars).",
            )
        )
    else:
        desc_text = str(desc_node.value).strip()
        if len(desc_text) > max_desc:
            findings.append(
                _finding(
                    rule_id="GHA-DESC-01",
                    severity="error",
                    path=path,
                    line=desc_node.line,
                    message=f"Action description is {len(desc_text)} chars; GitHub Marketplace requires < 125 chars.",
                    remediation=f"Shorten description to at most {max_desc} characters.",
                )
            )

    runs_node = root.get("runs")
    if runs_node is not None and runs_node.kind == "map":
        using_node = runs_node.get("using")
        if using_node is not None and using_node.kind == "scalar":
            runtime = str(using_node.value or "").strip().lower()
            dep_spec = rules["deprecated_node_runtimes"].get(runtime)
            if dep_spec:
                findings.append(
                    _finding(
                        rule_id=dep_spec["rule_id"],
                        severity=dep_spec["severity"],
                        path=path,
                        line=using_node.line,
                        message=f"Deprecated action runtime 'runs.using: {runtime}'. {dep_spec['note']}",
                        remediation=f"Migrate 'runs.using' to '{dep_spec['target']}'.",
                    )
                )
        steps_node = runs_node.get("steps")
        if steps_node is not None and steps_node.kind == "seq":
            for step in steps_node.value:
                if step.kind != "map":
                    continue
                uses_node = step.get("uses")
                if uses_node is not None:
                    step_findings, _ = _audit_uses_node(
                        uses_node=uses_node,
                        path=path,
                        context="runs.steps",
                        rules=rules,
                    )
                    findings.extend(step_findings)

    findings.extend(_check_static_secrets(node=root, path=path, rules=rules))
    return _summarize(path=path, kind="action", as_of=as_of, findings=findings)


def audit_artifact_text(
    content: str,
    *,
    path: str = "workflow.yml",
    kind: str = "auto",
    as_of: str = "2026-12-27",
) -> dict[str, Any]:
    """Dispatch audit for workflow or action.yml text."""
    resolved = kind
    if resolved == "auto":
        name = Path(path).name.lower()
        if name in ("action.yml", "action.yaml"):
            resolved = "action"
        else:
            root = parse_yaml_ast(content)
            resolved = "action" if (root.kind == "map" and root.get("runs") is not None and root.get("jobs") is None) else "workflow"
    if resolved == "action":
        return audit_action_text(content, path=path, as_of=as_of)
    if resolved == "workflow":
        return audit_workflow_text(content, path=path, as_of=as_of)
    raise ValueError(f"Unsupported artifact kind '{kind}'.")


def _summarize(
    *,
    path: str,
    kind: str,
    as_of: str,
    findings: list[dict[str, Any]],
) -> dict[str, Any]:
    findings_sorted = sorted(findings, key=lambda item: (item["path"], item["line"], item["rule_id"]))
    error_count = sum(1 for item in findings_sorted if item["severity"] == "error")
    warning_count = sum(1 for item in findings_sorted if item["severity"] == "warning")
    return {
        "path": path,
        "kind": kind,
        "as_of": as_of,
        "sunset_cutoff_date": RULES["sunset_cutoff_date"],
        "passed": error_count == 0,
        "error_count": error_count,
        "warning_count": warning_count,
        "finding_count": len(findings_sorted),
        "findings": findings_sorted,
    }


def findings_to_sarif(
    findings: list[dict[str, Any]],
    *,
    tool_name: str = "gha-fleetguard-2027",
    tool_version: str = "1.0.0",
) -> dict[str, Any]:
    """Convert audit findings into deterministic SARIF 2.1.0 JSON."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for item in findings:
        rule_id = str(item["rule_id"])
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": item.get("remediation") or item["message"]},
            }
        level = "error" if item["severity"] == "error" else "warning"
        text = item["message"]
        if item.get("remediation"):
            text = f"{text} Remediation: {item['remediation']}"
        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": text},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(item["path"])},
                            "region": {"startLine": max(1, int(item["line"]))},
                        }
                    }
                ],
            }
        )
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": tool_version,
                        "rules": [rules_by_id[k] for k in sorted(rules_by_id)],
                    }
                },
                "results": results,
            }
        ],
    }


def collect_folder_artifacts(folder: str, *, max_files: int = 500) -> list[dict[str, str]]:
    """Collect workflow and action YAML files from a local folder safely."""
    root = Path(folder).resolve()
    if not root.is_dir():
        raise ValueError(f"Directory not found: {folder}")
    discovered: list[Path] = []
    for candidate in sorted(root.rglob("*")):
        if not candidate.is_file():
            continue
        rel_parts = [p.lower() for p in candidate.relative_to(root).parts]
        if any(part in (".git", ".venv", "venv", "node_modules", "__pycache__") for part in rel_parts):
            continue
        name = candidate.name.lower()
        is_action = name in ("action.yml", "action.yaml")
        is_workflow = candidate.suffix.lower() in (".yml", ".yaml") and (
            ".github" in rel_parts or "workflows" in rel_parts or root.name.lower() == "workflows"
        )
        if not (is_action or is_workflow):
            continue
        discovered.append(candidate)
        if len(discovered) >= max_files:
            break
    if not discovered:
        raise ValueError(f"No workflow or action.yml files found under {folder}")
    artifacts: list[dict[str, str]] = []
    for file_path in discovered:
        rel = file_path.relative_to(root).as_posix()
        kind = "action" if file_path.name.lower() in ("action.yml", "action.yaml") else "workflow"
        artifacts.append(
            {
                "path": rel,
                "kind": kind,
                "content": file_path.read_text(encoding="utf-8", errors="replace"),
            }
        )
    return artifacts
