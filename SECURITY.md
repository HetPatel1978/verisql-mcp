# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

If you discover a security vulnerability in **VeriSQL MCP** (such as a SQL AST firewall bypass, RLS/PII bypass, OAuth 2.1 validation flaw, HMAC token forgery, SSRF, or indirect prompt-injection escape), please **do not** open a public GitHub issue.

Report privately via GitHub Security Advisories or email `security@verisql.dev` with:
- Minimal proof-of-concept SQL payload, policy YAML, or HTTP request
- Target database dialect and VeriSQL MCP version
- Expected vs. actual behavior

We acknowledge reports within 48 hours and publish coordinated advisories with fixes.

## Enterprise Deployment Security Checklist

1. **Enforce OAuth 2.1 (`VERISQL_AUTH_MODE=oauth2`):** VeriSQL fails closed at startup if `VERISQL_OAUTH_ISSUER`, `VERISQL_OAUTH_RESOURCE_URL`/`VERISQL_OAUTH_AUDIENCE`, `VERISQL_OAUTH_JWKS_URL`, or a 32+ byte `VERISQL_HMAC_SECRET` are missing.
2. **Use Separate Least-Privilege DB Roles & TLS:**
   - `VERISQL_READ_DATABASE_URL`: read-only DB role (or read replica) with TLS (`?ssl=require` / `?sslmode=require`).
   - `VERISQL_WRITE_DATABASE_URL`: DML-only role restricted to permitted tables with zero DDL grants.
3. **Never Run Default Demo Policies in Production:** Mount your organization's custom `policies.yaml` and `semantic_layer.yaml` read-only (`:ro`).
4. **Configure `VERISQL_ALLOWED_HOSTS` and `VERISQL_ALLOWED_ORIGINS`:** Include your ingress hostname (e.g. `mcp.yourcompany.com`) in `VERISQL_ALLOWED_HOSTS` and restrict `VERISQL_ALLOWED_ORIGINS` strictly to authorized AI client origins (`https://claude.ai`, `https://gemini.google.com`).
5. **Enable Tier-2 External Approval Webhook:** Set `VERISQL_REQUIRE_EXTERNAL_APPROVAL_FOR_TIER_2=true`, `VERISQL_APPROVAL_WEBHOOK_URL` (`https://` only; SSRF-protected), and `VERISQL_APPROVAL_WEBHOOK_SECRET`. (When unset and `require_external_approval_for_tier_2=false`, Tier-2 relies on interactive HITL confirmation.)
6. **Single-Replica / Sticky-Session Note (v0.1.x):** In-memory pending proposals (`_proposals`) and per-process rate-limit buckets require sticky sessions or single-replica deployment for multi-step `propose_mutation` -> `commit_mutation` flows. Rotate `VERISQL_HMAC_SECRET` during maintenance windows (rotation invalidates open proposal tokens and historical undo MACs).
7. **Isolate Audit Storage & Container Hardening:** Store `VERISQL_AUDIT_DATABASE_URL` separately from business data, set `fsGroup: 10001` for `/data` PVCs under `readOnlyRootFilesystem: true`, restrict outbound egress solely to your IdP JWKS + approval webhook, and run `verisql-mcp audit-verify` on a schedule.
