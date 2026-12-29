"""GHA FleetGuard-2027: offline GitHub Actions 2027 CI Sunset & OIDC MCP server."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from typing import Any

from gp_agent_chassis import AgentAssistedCheckout, Product, Server, obj, valid

from .auditor import (
    RULES,
    audit_action_text,
    audit_artifact_text,
    audit_workflow_text,
    collect_folder_artifacts,
    findings_to_sarif,
)

VERSION = "1.0.0"

PRODUCT = Product(
    command="gha-fleetguard-2027",
    package="gha-fleetguard-2027",
    version=VERSION,
    title="GHA FleetGuard-2027 CI Sunset Auditor",
    prefix="GHA_FLEETGUARD",
    key_prefix="GHA-",
    checkout=os.getenv("GHA_FLEETGUARD_CHECKOUT_URL") or None,
    benefit=os.getenv("GHA_FLEETGUARD_BENEFIT_ID") or "",
    price_hint_usd=19,
    billing_cycle="one_time",
    free_preview_tool="gha_audit_workflow",
)

_BATCH_TOOLS = frozenset({"gha_audit_fleet_batch", "gha_export_sarif"})
_PREVIEW_LIMIT = int(RULES["free_preview_limit"])

_STR = {"type": "string", "minLength": 1, "maxLength": 500_000}
_SHORT = {"type": "string", "minLength": 1, "maxLength": 256}
_OPT_SHORT = {"type": "string", "maxLength": 256}
_KIND_ENUM = {"type": "string", "enum": ["auto", "workflow", "action"]}
_ARTIFACT_SCHEMA = obj(
    {
        "path": _SHORT,
        "kind": _KIND_ENUM,
        "content": _STR,
    },
    ["content"],
)


def _handle_audit_workflow(
    workflow_yaml: str,
    *,
    path: str = "workflow.yml",
    as_of: str = "2026-12-27",
) -> dict[str, Any]:
    return audit_workflow_text(workflow_yaml, path=path, as_of=as_of)


def _handle_audit_action(
    action_yaml: str,
    *,
    path: str = "action.yml",
) -> dict[str, Any]:
    return audit_action_text(action_yaml, path=path)


def _handle_sunset_schedule(*, as_of: str = "2026-12-27") -> dict[str, Any]:
    return {"as_of": as_of, **RULES}


def _run_batch_artifacts(
    artifacts: list[dict[str, Any]],
    *,
    as_of: str = "2026-12-27",
    output_format: str = "json",
) -> dict[str, Any]:
    reports: list[dict[str, Any]] = []
    all_findings: list[dict[str, Any]] = []
    for idx, item in enumerate(artifacts, 1):
        art_path = str(item.get("path") or f"artifact-{idx}.yml")
        art_kind = str(item.get("kind") or "auto")
        report = audit_artifact_text(str(item["content"]), path=art_path, kind=art_kind, as_of=as_of)
        reports.append(report)
        all_findings.extend(report["findings"])
    error_count = sum(1 for f in all_findings if f["severity"] == "error")
    warning_count = sum(1 for f in all_findings if f["severity"] == "warning")
    payload: dict[str, Any] = {
        "as_of": as_of,
        "sunset_cutoff_date": RULES["sunset_cutoff_date"],
        "files_checked": len(reports),
        "passed_files": sum(1 for r in reports if r["passed"]),
        "failed_files": sum(1 for r in reports if not r["passed"]),
        "error_count": error_count,
        "warning_count": warning_count,
        "passed": error_count == 0,
        "reports": reports,
    }
    if output_format == "sarif":
        payload["sarif"] = findings_to_sarif(all_findings, tool_name=PRODUCT.command, tool_version=PRODUCT.version)
    return payload


def _handle_fleet_batch(
    *,
    artifacts: list[dict[str, Any]] | None = None,
    folder: str = "",
    format: str = "json",
    as_of: str = "2026-12-27",
) -> dict[str, Any]:
    items = artifacts if artifacts is not None else collect_folder_artifacts(folder)
    return _run_batch_artifacts(items, as_of=as_of, output_format=format)


def _handle_export_sarif(
    artifacts: list[dict[str, Any]],
    *,
    as_of: str = "2026-12-27",
) -> dict[str, Any]:
    batch = _run_batch_artifacts(artifacts, as_of=as_of, output_format="sarif")
    return {
        "as_of": as_of,
        "files_checked": batch["files_checked"],
        "error_count": batch["error_count"],
        "warning_count": batch["warning_count"],
        "passed": batch["passed"],
        "sarif": batch["sarif"],
    }


class FleetGuardServer(Server):
    """Server enforcing 1-3 free preview artifacts before chassis billing gate."""

    def call(
        self,
        name: str,
        args: Any,
        *,
        gate: AgentAssistedCheckout,
        headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        if name not in _BATCH_TOOLS:
            return super().call(name, args, gate=gate, headers=headers)
        if not isinstance(args, dict) or not valid(args, self.tools[name]["inputSchema"]):
            return {"status": "invalid_input"}
        if name == "gha_audit_fleet_batch":
            has_artifacts = "artifacts" in args
            has_folder = "folder" in args
            if has_artifacts == has_folder:
                return {"status": "invalid_input"}
            if has_folder and gate.remote:
                return {"status": "invalid_input"}
            try:
                items = args["artifacts"] if has_artifacts else collect_folder_artifacts(str(args["folder"]))
            except ValueError:
                return {"status": "invalid_input"}
        else:
            items = args["artifacts"]

        as_of = str(args.get("as_of") or "2026-12-27")
        fmt = str(args.get("format") or ("sarif" if name == "gha_export_sarif" else "json"))
        if len(items) <= _PREVIEW_LIMIT:
            if name == "gha_export_sarif":
                return {"status": "ok", "data": _handle_export_sarif(items, as_of=as_of)}
            return {"status": "ok", "data": _run_batch_artifacts(items, as_of=as_of, output_format=fmt)}

        try:
            authorized = gate.authorize(name, headers or {}, units=1)
        except Exception:
            return {"status": "billing_unavailable", "retry_after_seconds": 60}
        if not authorized:
            preview_items = items[:_PREVIEW_LIMIT]
            preview_data = (
                _handle_export_sarif(preview_items, as_of=as_of)
                if name == "gha_export_sarif"
                else _run_batch_artifacts(preview_items, as_of=as_of, output_format=fmt)
            )
            return {**gate.upgrade(name), "preview": preview_data}

        if name == "gha_export_sarif":
            return {"status": "ok", "data": _handle_export_sarif(items, as_of=as_of)}
        return {"status": "ok", "data": _run_batch_artifacts(items, as_of=as_of, output_format=fmt)}


server = FleetGuardServer(PRODUCT, stateless_http=True, json_response=True)

server.add(
    "gha_audit_workflow",
    _handle_audit_workflow,
    description="Audit one GitHub Actions workflow YAML for 2027 runner EOS, 40-char SHA pinning, OIDC hardening, and legacy Node 20-to-24 migration cleanup.",
    schema=obj({"workflow_yaml": _STR, "path": _OPT_SHORT, "as_of": _OPT_SHORT}, ["workflow_yaml"]),
)
server.add(
    "gha_audit_action",
    _handle_audit_action,
    description="Audit one action.yml manifest for Node 20/16/12 deprecation, composite step pinning, and Marketplace description length.",
    schema=obj({"action_yaml": _STR, "path": _OPT_SHORT}, ["action_yaml"]),
)
server.add(
    "gha_sunset_schedule",
    _handle_sunset_schedule,
    description="Return the canonical 2027 CI Sunset runner EOS, Node 24 action migration, and OIDC hardening rules catalog.",
    schema=obj({"as_of": _OPT_SHORT}),
)
server.add(
    "gha_audit_fleet_batch",
    _handle_fleet_batch,
    paid=True,
    description="Batch-audit 1-3 workflow/action artifacts free offline; >3 files requires license or meter credit, with JSON or SARIF output.",
    schema=obj(
        {
            "artifacts": {"type": "array", "minItems": 1, "maxItems": 500, "items": _ARTIFACT_SCHEMA},
            "folder": _SHORT,
            "format": {"type": "string", "enum": ["json", "sarif"]},
            "as_of": _OPT_SHORT,
        }
    ),
)
server.add(
    "gha_export_sarif",
    _handle_export_sarif,
    paid=True,
    description="Export deterministic SARIF 2.1.0 report for GitHub Actions workflow and action.yml audit findings.",
    schema=obj(
        {
            "artifacts": {"type": "array", "minItems": 1, "maxItems": 500, "items": _ARTIFACT_SCHEMA},
            "as_of": _OPT_SHORT,
        },
        ["artifacts"],
    ),
)


def _run_cli_audit(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="gha-fleetguard-2027 audit")
    parser.add_argument("target", help="Workflow/action file or directory to audit")
    parser.add_argument("--format", choices=["json", "sarif"], default="json")
    parser.add_argument("--sarif-out", default="")
    parser.add_argument("--as-of", default="2026-12-27")
    opts = parser.parse_args(argv)
    target_path = Path(opts.target)
    if target_path.is_file():
        items = [
            {
                "path": target_path.as_posix(),
                "kind": "auto",
                "content": target_path.read_text(encoding="utf-8", errors="replace"),
            }
        ]
    else:
        items = collect_folder_artifacts(str(target_path))
    data = _run_batch_artifacts(items, as_of=opts.as_of, output_format=opts.format)
    if opts.sarif_out:
        sarif_doc = data.get("sarif") or findings_to_sarif(
            [f for r in data["reports"] for f in r["findings"]],
            tool_name=PRODUCT.command,
            tool_version=PRODUCT.version,
        )
        Path(opts.sarif_out).write_text(json.dumps(sarif_doc, indent=2) + "\n", encoding="utf-8")
    out = data["sarif"] if opts.format == "sarif" else data
    print(json.dumps(out, indent=2))
    return 0 if data["passed"] else 1


def main() -> int:
    """Entry point for gha-fleetguard-2027 CLI and MCP server."""
    if len(sys.argv) > 1 and sys.argv[1] == "audit":
        return _run_cli_audit(sys.argv[2:])
    return server.main()
