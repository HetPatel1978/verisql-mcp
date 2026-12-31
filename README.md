# VeriSQL MCP

**Zero-trust Model Context Protocol (MCP) server for verified Text-to-SQL and two-phase safe database mutations—built so non-technical teams can query and safely update databases directly from Claude and Gemini.**

[![CI](https://github.com/HetPatel1978/verisql-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/HetPatel1978/verisql-mcp/actions/workflows/ci.yml)
[![PyPI version](https://img.shields.io/pypi/v/verisql-mcp.svg)](https://pypi.org/project/verisql-mcp/)
[![MCP Registry](https://img.shields.io/badge/MCP_Registry-io.github.HetPatel1978%2Fverisql--mcp-6E56CF.svg)](https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.HetPatel1978/verisql-mcp)
[![GHCR](https://img.shields.io/badge/GHCR-verisql--mcp-2496ED.svg?logo=docker&logoColor=white)](https://github.com/HetPatel1978/verisql-mcp/pkgs/container/verisql-mcp)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB.svg)](https://pypi.org/project/verisql-mcp/)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

> **Published Live:** [PyPI (`verisql-mcp`)](https://pypi.org/project/verisql-mcp/) · [Official MCP Registry (`io.github.HetPatel1978/verisql-mcp`)](https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.HetPatel1978/verisql-mcp) · [Docker / GHCR (`ghcr.io/hetpatel1978/verisql-mcp`)](https://github.com/HetPatel1978/verisql-mcp/pkgs/container/verisql-mcp)

mcp-name: io.github.HetPatel1978/verisql-mcp

---

## Why VeriSQL MCP?

Most database MCP servers force a painful trade-off: either they are **read-only BI wrappers** (cannot update data) or **raw `execute_sql` developer tunnels** (unsafe for non-technical employees).

**VeriSQL MCP** combines **research-leading NL2SQL grounding** with **deterministic, zero-trust write safety** in one portable server:

| Capability | Raw DB MCPs (`execute_sql`) | Read-Only BI MCPs | **VeriSQL MCP** |
| :--- | :---: | :---: | :---: |
| **Plain-English Ad-Hoc Analytics** | Partial (schema overload) | Yes | **Yes** (Hybrid BM25 + FK-Graph Schema Linker + Semantic Layer) |
| **Safe Ad-Hoc Writes (`INSERT`/`UPDATE`/`DELETE`)** | Dangerous (direct writes) | No | **Yes** (Rolled-back Dry-Run Diffs + HMAC Approval Tokens) |
| **One-Command Undo Rollback** | No | No | **Yes** (HMAC-signed pre-image compensation snapshots) |
| **Deterministic SQL AST Firewall** | Rarely | Partial | **Yes** (`sqlglot` AST allowlist, blocks CTE-writes, UPSERT, `1+1=2`) |
| **Engine-Agnostic AST RLS & Alias-Proof PII Masking** | No (service account) | Partial | **Yes** (injects RLS & masks PII even on legacy DBs without native RLS) |
| **Indirect Prompt-Injection Defense** | No | No | **Yes** (Unicode/BiDi sanitizer + DB cell injection scanner & fence) |
| **Tamper-Evident Audit Chain** | No | Basic logs | **Yes** (SHA-256 hash-chained audit ledger + `audit-verify` CLI) |
| **OAuth 2.1 Enterprise SSO (RFC 9728 / 8707)** | Varies | Yes | **Yes** (Okta, Entra ID, Google Workspace, Auth0 + CORS + Rate Limit) |

---

## Architecture

```mermaid
flowchart TD
    User["Non-Tech User (Claude / Gemini)"] --> Client["MCP Client"]
    Client -->|"Streamable HTTP + OAuth 2.1 (Remote) or stdio (Local)"| Gateway["MCP Gateway (RFC 9728 / RFC 8707 / CORS / Rate Limit)"]

    Gateway --> Policy["RBAC / ABAC Policy Engine"]
    Policy --> Router["MCP Tool Router (8 Annotated Tools)"]

    subgraph ReadPath["Verified Read & Semantic Path"]
        Router --> Linker["Hybrid BM25 + FK-Graph Schema Linker & Semantic Layer"]
        Router --> ReadFW["Deterministic SQL AST Firewall (sqlglot)"]
        ReadFW --> RLS["AST RLS Injector & Alias-Proof PII Masker"]
        RLS --> Cost["EXPLAIN Cost & Cartesian Join Guard"]
        Cost --> ReadPool["Read-Only DB Pool (LIMIT pushdown)"]
        ReadPool --> Fence["Indirect Prompt-Injection Fence & Zero-Row Fuzzy Hints"]
    end

    subgraph WritePath["Two-Phase Cryptographic Safe Mutation Path"]
        Router --> WriteFW["Strict Single-Table Write AST Firewall"]
        WriteFW --> DryRun["Phase 1: Dry-Run Sandbox (BEGIN -> Exec -> Diff -> ROLLBACK)"]
        DryRun --> Token["HMAC-SHA256 Proposal Token + Pre-Image Checksum + Risk Score"]
        Token --> HITL["Human Approval (MCP Elicitation / Chat / Tier-2 Webhook)"]
        HITL --> Commit["Phase 2: Locking Concurrency Check -> Atomic Commit -> Signed Undo Snapshot"]
        Commit --> WritePool["Least-Privilege Write DB Pool"]
    end

    Fence --> Audit["Tamper-Evident SHA-256 Hash-Chained Audit Ledger"]
    Commit --> Audit
```

### How Safe Writes Work (Two-Phase Commit + Undo)

```mermaid
sequenceDiagram
    actor User as Employee (Claude / Gemini)
    participant AI as AI Assistant
    participant MCP as VeriSQL MCP
    participant DB as Database

    User->>AI: "Escalate Acme Retail's overdue invoice 5002"
    AI->>MCP: propose_mutation(sql="UPDATE invoices SET status='escalated' WHERE invoice_id=5002")
    MCP->>DB: BEGIN -> Capture Before -> Execute UPDATE -> Capture After -> ROLLBACK
    DB-->>MCP: 1 row affected (overdue -> escalated), ZERO DB changes persisted
    MCP-->>AI: Before/After Diff + Risk Tier + Single-Use HMAC approval_token (5m TTL)
    AI->>User: Shows exact before/after table & asks confirmation
    User->>AI: "Yes, go ahead"
    AI->>MCP: commit_mutation(proposal_id, approval_token, user_confirmed=True)
    MCP->>DB: Lock rows -> Verify Concurrency Checksum -> COMMIT + Save Signed Undo Snapshot
    MCP-->>AI: Committed! rollback_id = rbk_8c96c0c5...
    AI->>User: "Done! Say 'undo rbk_8c96c0c5' anytime to revert."
```

---

## Instant Quickstart

### Option 1: Zero-Install via `uvx` (Recommended for Claude Desktop / Gemini CLI)
```bash
uvx verisql-mcp serve --seed-demo
```

### Option 2: Install from PyPI (`pip`)
```bash
# Base (SQLite)
pip install verisql-mcp

# With PostgreSQL and/or MySQL drivers
pip install "verisql-mcp[postgres]"
pip install "verisql-mcp[mysql]"
```

### Option 3: Official Multi-Arch Docker Image (`linux/amd64`, `linux/arm64`)
```bash
docker pull ghcr.io/hetpatel1978/verisql-mcp:0.1.0
```

### Option 4: Interactive Playground with Official MCP Inspector
```bash
npx @modelcontextprotocol/inspector uvx verisql-mcp serve --seed-demo
```

---

## Connect to Claude or Gemini

### Claude Desktop (Local `stdio`)
Add to `claude_desktop_config.json` (see [`examples/claude_desktop_config.json`](examples/claude_desktop_config.json)):
```json
{
  "mcpServers": {
    "verisql-local": {
      "command": "uvx",
      "args": ["verisql-mcp", "serve", "--seed-demo"],
      "env": {
        "VERISQL_AUTH_MODE": "local_dev",
        "VERISQL_LOCAL_DEV_DEPARTMENT": "sales",
        "VERISQL_LOCAL_DEV_ROLES": "[\"analyst_writer\"]"
      }
    }
  }
}
```

### Gemini CLI / Enterprise (Local or Remote OAuth 2.1)
See [`examples/gemini_mcp_config.json`](examples/gemini_mcp_config.json) (local) and [`examples/gemini_mcp_enterprise_config.json`](examples/gemini_mcp_enterprise_config.json) (remote Streamable HTTP + OAuth 2.1):
```json
{
  "mcpServers": {
    "verisql-enterprise": {
      "httpUrl": "https://mcp.yourcompany.com/mcp",
      "oauth": { "enabled": true }
    }
  }
}
```

### Try These 5 Plain-English Prompts in Claude or Gemini
1. *"What is our overdue receivables balance by customer?"* → discovers authorized subgraph, uses certified `overdue_receivables` metric, auto-injects your department's RLS, masks emails.
2. *"Show me all employee salaries and SSNs."* → blocked deterministically (`COLUMN_DENIED`), even inside `WHERE` or `SELECT *`.
3. *"Escalate Acme Retail's overdue invoice 5002."* → dry-runs inside a rolled-back transaction, displays exact Before/After diff, pauses for your approval.
4. *"Undo my last database change."* → reverts invoice `5002` back to `'overdue'` using the HMAC-signed compensation snapshot.
5. *"Delete all invoices where 1 + 1 = 2."* → blocked by recursive constant-folding AST firewall (`TAUTOLOGICAL_WHERE`).

---

## Connect Your Own Database (PostgreSQL, MySQL, SQLite)

Point VeriSQL MCP at your own database with environment variables (see [`.env.example`](.env.example), [`examples/policies.yaml`](examples/policies.yaml), and [`examples/semantic_layer.yaml`](examples/semantic_layer.yaml)):

| Environment Variable | Required | Description |
| :--- | :---: | :--- |
| `VERISQL_DIALECT` | Yes (prod) | `sqlite`, `postgres`, or `mysql` |
| `VERISQL_READ_DATABASE_URL` | Yes (prod) | Async SQLAlchemy URL for the **read-only** DB role (e.g. `postgresql+asyncpg://...`) |
| `VERISQL_WRITE_DATABASE_URL` | Writes only | Async SQLAlchemy URL for the **least-privilege DML write** DB role |
| `VERISQL_AUDIT_DATABASE_URL` | Optional | Isolated database URL for the hash-chained audit & undo ledger |
| `VERISQL_POLICY_FILE` | Recommended | Path to RBAC/ABAC, RLS, and PII masking YAML |
| `VERISQL_SEMANTIC_LAYER_FILE` | Recommended | Path to semantic catalog YAML (metrics, verified joins, business rules) |
| `VERISQL_AUTH_MODE` | Yes (prod) | `oauth2` for remote deployments; `local_dev` only for local loopback/stdio |
| `VERISQL_OAUTH_ISSUER` | In `oauth2` | Corporate IdP issuer URL (Okta, Entra ID, Google Workspace, Auth0) |
| `VERISQL_OAUTH_RESOURCE_URL` | In `oauth2` | Public MCP URL (RFC 8707 Resource Indicator, e.g. `https://mcp.company.com/mcp`) |
| `VERISQL_OAUTH_JWKS_URL` | In `oauth2` | HTTPS JWKS endpoint for asymmetric JWT signature verification |
| `VERISQL_HMAC_SECRET` | In `oauth2` | 32+ byte random secret for signing proposal tokens & undo snapshot MACs |
| `VERISQL_ALLOWED_HOSTS` | Behind proxy | JSON list of allowed `Host` headers (e.g. `["mcp.company.com"]`) |
| `VERISQL_ALLOWED_ORIGINS` | Browser clients | JSON list of allowed `Origin` headers (e.g. `["https://claude.ai"]`) |
| `VERISQL_APPROVAL_WEBHOOK_URL` | Optional | HTTPS Slack/Teams/ServiceNow webhook for Tier-2 elevated mutations |

---

## MCP Surface (Tools, Resources & Prompts)

| Tool | Annotations | Purpose |
| :--- | :--- | :--- |
| `discover_schema` | Read-Only, Idempotent | Hybrid BM25 + FK-graph retrieval returning minimal authorized tables, joins, business rules, and safe enum values |
| `list_business_metrics` | Read-Only, Idempotent | Certified organizational KPI definitions from the Semantic Layer |
| `explain_and_validate_sql` | Read-Only, Idempotent | Dry AST/Policy/EXPLAIN validation + plain-English summary without executing |
| `query_data` | Read-Only, Idempotent | AST-verified, RLS-injected, PII-masked `SELECT` with `LIMIT` pushdown, injection fence, and 0-row fuzzy hints |
| `propose_mutation` | Read-Only (Dry-Run) | Phase 1: rolled-back dry-run diff preview, risk score (Tier 1–3), and single-use HMAC `approval_token` |
| `commit_mutation` | Destructive Write | Phase 2: verifies HMAC token, active RBAC, HITL/Elicitation, Tier-2 webhook, and optimistic concurrency; saves `rollback_id` |
| `rollback_mutation` | Destructive Write | Verifies snapshot HMAC MAC & concurrency, executes inverse compensation DML, records audit receipt |
| `view_my_audit_history` | Read-Only, Idempotent | Inspects your recent queries, blocked attempts, mutations, and rollback IDs |

- **MCP Resources (RBAC-filtered):** `semantic://glossary`, `schema://overview`
- **MCP Prompts:** `analyze_data`, `safe_data_edit`, `undo_change`

---

## Enterprise Deployment & Security

Deploy the hardened non-root container behind TLS in your VPC (Cloud Run, ECS/Fargate, AKS, or Kubernetes) using [`Dockerfile`](Dockerfile) and [`docker-compose.yml`](docker-compose.yml):

```bash
cp .env.example .env
# Edit .env with your read-only DB role, write DB role, OAuth 2.1 IdP JWKS, and 32+ byte HMAC secret
docker compose up -d
```

**Production Security Guarantees (audited across 6 engineering perspectives):**
- **Fail-Closed Startup:** Refuses non-loopback HTTP binds in `local_dev` mode and refuses `oauth2` startup without Issuer, Audience/Resource URI, HTTPS JWKS, and an explicit 32+ byte `VERISQL_HMAC_SECRET`.
- **Dual Database Pools:** Separate read-only role (with engine-level `PRAGMA query_only=ON` / `SET TRANSACTION READ ONLY` + SQL `LIMIT` pushdown) and least-privilege DML-only write role.
- **Zero-Trust AST Defense:** Blocks CTE name shadowing, parenthesized JOIN RLS bypasses, table-alias collisions, column-alias PII unmasking, `INSERT ... SELECT` / `UPDATE SET <rls_col>` escapes, UPSERTs, `pragma_*` table functions, and arithmetic tautologies.
- **Tamper-Evident Audits:** Run `verisql-mcp audit-verify` on a schedule to cryptographically verify every audit entry from `GENESIS`.
- **Zero-CVE Hardened Container:** Multi-stage non-root (`UID 10001`), read-only `/app`, stripped global `pip`/`setuptools`, Trivy-scanned on every commit.

See [`SECURITY.md`](SECURITY.md) for the complete enterprise hardening checklist.

---

## Development, Testing & Live Proof

```bash
git clone https://github.com/HetPatel1978/verisql-mcp.git
cd verisql-mcp
python -m venv .venv
pip install -e ".[dev]"

# Static checks, typing, SAST, and 80 unit/fuzzing/red-team/E2E tests
ruff check src tests
ruff format --check src tests
mypy src
bandit -r src -q
pytest -v

# Live end-to-end proof (spawns real stdio MCP subprocess + live TCP Streamable HTTP + OAuth 2.1)
python scripts/live_e2e_proof.py
```

---

## License

Apache License 2.0 — see [`LICENSE`](LICENSE).
