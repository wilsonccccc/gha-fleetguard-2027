"""Offline pytest suite for gha-fleetguard-2027."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys

from gp_agent_chassis import AgentAssistedCheckout
from gp_agent_chassis.generate import openapi as build_openapi

from gha_fleetguard_2027 import PRODUCT, audit_action_text, audit_workflow_text, findings_to_sarif, server

ROOT = Path(__file__).resolve().parents[1]

PIN_CHECKOUT = "actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09"
PIN_PYTHON = "actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065"


def test_runner_eos_runs_on_and_matrix() -> None:
    wf = f"""name: CI
on: push
permissions:
  contents: read
env:
  FORCE_JAVASCRIPT_ACTIONS_TO_NODE24: "true"
jobs:
  lint:
    timeout-minutes: 10
    runs-on: ubuntu-22.04
    steps:
      - uses: {PIN_CHECKOUT}
  matrix_job:
    timeout-minutes: 15
    runs-on: ${{{{ matrix.os }}}}
    strategy:
      matrix:
        os: [ubuntu-22.04, macos-13, windows-2019, ubuntu-24.04]
        include:
          - os: ubuntu-20.04
    steps:
      - uses: {PIN_CHECKOUT}
"""
    report = audit_workflow_text(wf, path=".github/workflows/ci.yml")
    rules = {(f["rule_id"], f["line"]) for f in report["findings"]}
    assert ("GHA-RUNNER-EOS-01", 10) in rules
    assert ("GHA-RUNNER-EOS-01", 18) in rules
    assert ("GHA-RUNNER-EOS-03", 18) in rules
    assert ("GHA-RUNNER-EOS-04", 18) in rules
    assert ("GHA-RUNNER-EOS-02", 20) in rules
    assert report["passed"] is False


def test_node20_legacy_actions_and_missing_opt_in() -> None:
    wf = """name: Legacy Actions
on: push
permissions:
  contents: read
jobs:
  build:
    timeout-minutes: 10
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
      - uses: actions/setup-node@v4
      - uses: actions/upload-artifact@v4
      - uses: actions/download-artifact@v4
      - uses: actions/cache@v4
"""
    report = audit_workflow_text(wf, path=".github/workflows/legacy.yml")
    pin_lines = [f["line"] for f in report["findings"] if f["rule_id"] == "GHA-PIN-01"]
    node24_lines = [f["line"] for f in report["findings"] if f["rule_id"] == "GHA-NODE24-04"]
    env_warnings = [f for f in report["findings"] if f["rule_id"] == "GHA-NODE24-ENV-01"]
    assert pin_lines == [10, 11, 12, 13, 14, 15]
    assert node24_lines == [10, 11, 12, 13, 14, 15]
    assert len(env_warnings) == 1
    assert env_warnings[0]["severity"] == "warning"


def test_action_yml_node20_and_description_length() -> None:
    long_desc = "x" * 125
    action_yml = f"""name: Legacy JS Action
description: "{long_desc}"
runs:
  using: node20
  main: dist/index.js
"""
    report = audit_action_text(action_yml, path="action.yml")
    by_rule = {f["rule_id"]: f for f in report["findings"]}
    assert "GHA-DESC-01" in by_rule
    assert by_rule["GHA-DESC-01"]["line"] == 2
    assert "GHA-NODE24-01" in by_rule
    assert by_rule["GHA-NODE24-01"]["line"] == 4
    assert report["passed"] is False


def test_supply_chain_triggers_permissions_timeout_and_static_secret() -> None:
    wf = """name: Risky Release
on:
  pull_request_target:
    types: [opened]
permissions: write-all
jobs:
  publish:
    runs-on: ubuntu-24.04
    env:
      PYPI_API_TOKEN: ${{ secrets.PYPI_API_TOKEN }}
    steps:
      - uses: actions/checkout@v4
      - name: Upload
        run: |
          echo "TWINE_PASSWORD check: ok"
          twine upload dist/*
"""
    report = audit_workflow_text(wf, path=".github/workflows/release.yml")
    rule_ids = {f["rule_id"] for f in report["findings"]}
    assert "GHA-TRIG-01" in rule_ids
    assert "GHA-PERM-02" in rule_ids
    assert "GHA-TIMEOUT-01" in rule_ids
    assert "GHA-OIDC-01" in rule_ids
    assert "GHA-PIN-01" in rule_ids


def test_missing_permissions_flagged_and_hardened_workflow_passes() -> None:
    no_perm_wf = f"""name: Missing Perms
on: push
env:
  FORCE_JAVASCRIPT_ACTIONS_TO_NODE24: "true"
jobs:
  build:
    timeout-minutes: 10
    runs-on: ubuntu-24.04
    steps:
      - uses: {PIN_CHECKOUT}
"""
    rep_fail = audit_workflow_text(no_perm_wf, path=".github/workflows/noperms.yml")
    assert any(f["rule_id"] == "GHA-PERM-01" for f in rep_fail["findings"])
    assert rep_fail["passed"] is False

    clean_wf = f"""name: Hardened Release
on:
  workflow_dispatch:
permissions:
  contents: read
env:
  FORCE_JAVASCRIPT_ACTIONS_TO_NODE24: "true"
jobs:
  build:
    timeout-minutes: 15
    runs-on: ubuntu-24.04
    steps:
      - uses: {PIN_CHECKOUT}
        with:
          persist-credentials: false
      - uses: {PIN_PYTHON}
        with:
          python-version: '3.12'
      - name: Run checks
        run: |
          echo "key: value inside script is ignored"
          pytest -q
"""
    rep_ok = audit_workflow_text(clean_wf, path=".github/workflows/clean.yml")
    assert rep_ok["passed"] is True
    assert rep_ok["error_count"] == 0
    assert rep_ok["warning_count"] == 0


def test_sarif_210_schema_and_line_numbers() -> None:
    wf = "name: S\non: push\npermissions:\n  contents: read\njobs:\n  b:\n    timeout-minutes: 5\n    runs-on: ubuntu-22.04\n    steps:\n      - uses: actions/checkout@v4\n"
    report = audit_workflow_text(wf, path=".github/workflows/s.yml")
    sarif = findings_to_sarif(report["findings"])
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    results = sarif["runs"][0]["results"]
    assert results
    lines_by_rule = {r["ruleId"]: r["locations"][0]["physicalLocation"]["region"]["startLine"] for r in results}
    assert lines_by_rule["GHA-RUNNER-EOS-01"] == 8
    assert lines_by_rule["GHA-PIN-01"] == 10
    assert lines_by_rule["GHA-NODE24-04"] == 10


def test_batch_preview_and_chassis_gate() -> None:
    wf = f"name: Clean\non: push\npermissions:\n  contents: read\nenv:\n  FORCE_JAVASCRIPT_ACTIONS_TO_NODE24: 'true'\njobs:\n  b:\n    timeout-minutes: 5\n    runs-on: ubuntu-24.04\n    steps:\n      - uses: {PIN_CHECKOUT}\n"
    gate = AgentAssistedCheckout(PRODUCT, online=False, remote=False)
    three = [{"path": f"w{i}.yml", "content": wf} for i in range(1, 4)]
    res_free = server.call("gha_audit_fleet_batch", {"artifacts": three}, gate=gate)
    assert res_free["status"] == "ok"
    assert res_free["data"]["files_checked"] == 3

    four = [{"path": f"w{i}.yml", "content": wf} for i in range(1, 5)]
    res_gated = server.call("gha_audit_fleet_batch", {"artifacts": four}, gate=gate)
    assert res_gated["status"] == "upgrade_required"
    assert res_gated["hitl_polar_one_time_url"] is None
    assert res_gated["autonomous_apify_mcp_url"] is None
    assert res_gated["autonomous_x402_url"] is None
    assert res_gated["preview"]["files_checked"] == 3

    remote_gate = AgentAssistedCheckout(PRODUCT, online=False, remote=True)
    res_remote_folder = server.call("gha_audit_fleet_batch", {"folder": str(ROOT)}, gate=remote_gate)
    assert res_remote_folder == {"status": "invalid_input"}


def test_cli_list_server_json_and_openapi_parity() -> None:
    tools_json = json.loads((ROOT / "tools.json").read_text(encoding="utf-8"))
    openapi_json = json.loads((ROOT / "openapi.json").read_text(encoding="utf-8"))
    server_json = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
    readme = (ROOT / "README.md").read_text(encoding="utf-8")

    env = {
        **os.environ,
        "PYTHONPATH": os.pathsep.join(
            [str(ROOT / "src"), str(ROOT.parent / "gp_agent_chassis" / "src")]
        ),
    }
    proc = subprocess.run(
        [sys.executable, "-m", "gha_fleetguard_2027", "--list"],
        cwd=str(ROOT),
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=True,
    )
    cli_tools = json.loads(proc.stdout)
    assert cli_tools == tools_json
    assert openapi_json == build_openapi(server)
    assert server_json["name"] == "io.github.GodParticle72774/gha-fleetguard-2027"
    assert 1 <= len(server_json["title"]) <= 100
    assert 1 <= len(server_json["description"]) <= 100
    assert f"<!-- mcp-name: {server_json['name']} -->" in readme
