"""Command-line interface for VeriSQL MCP."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from sqlalchemy.engine import make_url

from verisql_mcp.audit.ledger import AuditLedger
from verisql_mcp.config import ServerSettings, default_demo_db_url, load_policy_document
from verisql_mcp.db.demo_seed import seed_demo_database
from verisql_mcp.security.auth import validate_transport_security
from verisql_mcp.semantic.catalog import load_semantic_catalog
from verisql_mcp.server.mcp_server import configure_logging, run_server


def _sqlite_path_from_url(url: str) -> Path | None:
    try:
        parsed = make_url(url)
        if (
            parsed.drivername.startswith("sqlite")
            and parsed.database
            and parsed.database != ":memory:"
        ):
            return Path(parsed.database)
    except Exception:
        return None
    return None


def _cmd_init_demo(args: argparse.Namespace) -> int:
    target = asyncio.run(seed_demo_database(args.path))
    print(f"Seeded VeriSQL enterprise demo database at: {target}")
    print("Tables created: departments, employees, customers, orders, invoices")
    return 0


def _cmd_validate_config(_args: argparse.Namespace) -> int:
    settings = ServerSettings()
    validate_transport_security(settings)
    policy = load_policy_document(settings.policy_file)
    catalog = load_semantic_catalog(settings.semantic_layer_file)
    summary = {
        "status": "valid",
        "dialect": settings.dialect.value,
        "transport": settings.transport,
        "auth_mode": settings.auth_mode,
        "roles_configured": sorted(policy.roles.keys()),
        "semantic_tables": sorted(catalog.tables.keys()),
        "semantic_metrics": [m.name for m in catalog.metrics],
    }
    print(json.dumps(summary, indent=2))
    return 0


def _cmd_audit_verify(args: argparse.Namespace) -> int:
    settings = ServerSettings()
    audit_url = args.audit_url or settings.audit_database_url

    async def _verify() -> tuple[bool, int, int | None]:
        ledger = AuditLedger(audit_url)
        try:
            return await ledger.verify_chain_integrity()
        finally:
            await ledger.close()

    valid, count, bad_seq = asyncio.run(_verify())
    print(
        json.dumps(
            {
                "chain_valid": valid,
                "entries_verified": count,
                "first_corrupted_seq_id": bad_seq,
            },
            indent=2,
        )
    )
    return 0 if valid else 1


def _cmd_serve(args: argparse.Namespace) -> int:
    configure_logging()
    overrides: dict[str, object] = {}
    if args.transport:
        overrides["transport"] = args.transport
    if args.host:
        overrides["host"] = args.host
    if args.port:
        overrides["port"] = args.port

    settings = ServerSettings(**overrides)  # type: ignore[arg-type]

    # Auto-seed local SQLite demo DB when --seed-demo is passed or default demo DB doesn't exist
    sqlite_target = _sqlite_path_from_url(settings.read_database_url)
    if sqlite_target is not None and (
        args.seed_demo
        or (settings.read_database_url == default_demo_db_url() and not sqlite_target.exists())
    ):
        asyncio.run(seed_demo_database(sqlite_target))

    run_server(settings)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="verisql-mcp",
        description="VeriSQL MCP — Zero-trust Text-to-SQL and safe-mutation MCP server.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Run the VeriSQL MCP server (stdio or streamable-http)")
    p_serve.add_argument("--transport", choices=["stdio", "streamable-http"], default=None)
    p_serve.add_argument("--host", default=None)
    p_serve.add_argument("--port", type=int, default=None)
    p_serve.add_argument(
        "--seed-demo",
        action="store_true",
        help="Seed the configured SQLite database with enterprise demo data before starting",
    )
    p_serve.set_defaults(func=_cmd_serve)

    p_demo = sub.add_parser("init-demo", help="Create and seed the enterprise demo SQLite database")
    p_demo.add_argument("--path", default="./verisql_demo.db")
    p_demo.set_defaults(func=_cmd_init_demo)

    p_val = sub.add_parser(
        "validate-config", help="Validate environment, policies, and semantic catalog"
    )
    p_val.set_defaults(func=_cmd_validate_config)

    p_aud = sub.add_parser("audit-verify", help="Cryptographically verify the audit log hash chain")
    p_aud.add_argument("--audit-url", default=None)
    p_aud.set_defaults(func=_cmd_audit_verify)

    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    code = int(args.func(args))
    sys.exit(code)
