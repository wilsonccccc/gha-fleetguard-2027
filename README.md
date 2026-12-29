# GHA FleetGuard-2027 (`L3-11-02`)

[![Glama MCP Server](https://glama.ai/mcp/servers/GodParticle72774/gha-fleetguard-2027/badges/score.svg)](https://glama.ai/mcp/servers/GodParticle72774/gha-fleetguard-2027)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-godparticle72774-gha-fleetguard-2027-0c126385/badge.svg)](https://www.tensorblock.co/mcp/servers/github-godparticle72774-gha-fleetguard-2027-0c126385)


Deterministic, offline GitHub Actions workflow and `action.yml` YAML/AST auditor built on `gp-agent-chassis` for the **2027 CI Sunset** (`ubuntu-22.04` EOS `2027-04-01`), **40-character SHA pinning**, **OIDC least-privilege hardening**, and **post-Node 20 removal Node 24 migration cleanup**.

**Zero-Upload Browser Preview:** [godparticle.dev/playgrounds/gha-npm-oidc-2027.html](https://godparticle.dev/playgrounds/gha-npm-oidc-2027.html) · **Directory:** [Glama](https://glama.ai/mcp/servers/GodParticle72774/gha-fleetguard-2027) · [TensorBlock PR #13481](https://github.com/TensorBlock/awesome-mcp-servers/pull/13481) · `mcpservers.org` Free queue submitted

## What It Checks

1. **Runner End-of-Support (EOS) Detection** — Flags `ubuntu-22.04`, `ubuntu-20.04`, `macos-13`, and `windows-2019` across both `runs-on` and `strategy.matrix` lists, providing replacement targets (`ubuntu-24.04` / `ubuntu-latest`, `macos-15`, `windows-2025`).
2. **Supply-Chain & OIDC Hardening** — Flags unpinned `uses:` references (requiring 40-char lowercase hex commit SHAs), dangerous triggers (`pull_request_target`, `issue_comment`), missing `permissions:` declarations or `write-all` permissions, missing `timeout-minutes`, static token anti-patterns (`PYPI_API_TOKEN`, `TWINE_PASSWORD`), and `action.yml` descriptions >= 125 characters.
3. **Node 24 Migration Cleanup (Post-Sept 2026 Node 20 Removal)** — Flags lingering `action.yml` `runs.using` values (`node20`, `node16`, `node12`), legacy Node 20 action major tags (including `# v4`-style trailing comments on SHA-pinned refs: `actions/checkout@v1..v4`, `actions/setup-python@v1..v5`, `actions/setup-node@v1..v4`, `actions/upload-artifact@v1..v4`, `actions/download-artifact@v1..v4`, `actions/cache@v1..v4`), and missing `FORCE_JAVASCRIPT_ACTIONS_TO_NODE24` enforcement for self-hosted/legacy runners.
4. **SARIF 2.1.0 & Batch Fleet Auditing** — Produces deterministic line-aware JSON and SARIF 2.1.0 reports, with 1–3 free preview files and `gp-agent-chassis` gating for larger batches.

## Usage

```bash
gha-fleetguard-2027 --list
gha-fleetguard-2027 --transport stdio
gha-fleetguard-2027 --transport http --host 127.0.0.1 --port 8000
gha-fleetguard-2027 audit .github/workflows --format sarif --sarif-out gha-report.sarif
```

## Permissive Dependencies Only

- Python 3.10+ standard library (pure-stdlib line-aware YAML/AST scanner; zero `yaml.load`)
- `gp-agent-chassis>=1.0.1,<2` (MIT)

## Disclaimer

> **Engineering Disclaimer:** Deterministic technical validation software provided strictly "as is" for informational and internal engineering CI/CD inspection workflows. It is not a substitute for qualified human engineering or security review. Verify all findings against official GitHub Actions documentation prior to production deployment.

<!-- mcp-name: io.github.GodParticle72774/gha-fleetguard-2027 -->

## Tool Reference

- `gha_audit_workflow` · Audit one GitHub Actions workflow YAML for 2027 runner EOS, 40-char SHA pinning, OIDC hardening, and legacy Node 20-to-24 migration cleanup. (Free)
- `gha_audit_action` · Audit one action.yml manifest for Node 20/16/12 deprecation, composite step pinning, and Marketplace description length. (Free)
- `gha_sunset_schedule` · Return the canonical 2027 CI Sunset runner EOS, Node 24 action migration, and OIDC hardening rules catalog. (Free)
- `gha_audit_fleet_batch` · Batch-audit 1-3 workflow/action artifacts free offline; >3 files requires license or meter credit, with JSON or SARIF output. (Paid)
- `gha_export_sarif` · Export deterministic SARIF 2.1.0 report for GitHub Actions workflow and action.yml audit findings. (Paid)

## GodParticle products

| Price (USD) | Product |
| ---: | --- |
| $19 | [1099 IRIS and 1099-DA offline pack](https://payhip.com/b/YjcMb?utm_source=github&utm_medium=readme) |
| $49 | [1099 Pro · 51 jurisdictions](https://godparticle.dev/?utm_source=github&utm_medium=readme#validators) |
| $149 | [Pro Pass · 10 offline packs](https://payhip.com/b/kwZar?utm_source=github&utm_medium=readme) |
| $299 | [Team Pack · five seats](https://payhip.com/b/zBwAQ?utm_source=github&utm_medium=readme) |

Offline packs include their own tools. They do not activate licensed MCP features.
