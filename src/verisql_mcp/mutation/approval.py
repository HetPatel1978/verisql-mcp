"""SSRF-hardened external out-of-band approval webhook client for Tier-2 elevated mutations."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import socket
from dataclasses import dataclass
from urllib.parse import urlparse

import httpx
import structlog

from verisql_mcp.models import MutationProposal

logger = structlog.get_logger(__name__)

_MAX_RESPONSE_BYTES = 65_536


@dataclass(frozen=True)
class ApprovalResult:
    approved: bool
    reference: str | None = None
    reason: str = ""


def _validate_webhook_target(url: str, *, allow_loopback: bool = False) -> None:
    """Validate webhook URL scheme and block SSRF to link-local/metadata/private IP ranges."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("Approval webhook URL has no hostname.")
    is_loopback_host = host in ("localhost", "127.0.0.1", "::1")
    if parsed.scheme != "https" and not (
        allow_loopback and is_loopback_host and parsed.scheme == "http"
    ):
        raise ValueError("Approval webhook URL must use https://.")

    # Resolve IP addresses and block cloud metadata / link-local / private networks
    try:
        addr_infos = socket.getaddrinfo(
            host, parsed.port or (443 if parsed.scheme == "https" else 80)
        )
    except socket.gaierror as exc:
        raise ValueError("Approval webhook hostname could not be resolved.") from exc

    for _, _, _, _, sockaddr in addr_infos:
        ip_str = str(sockaddr[0])
        ip_obj = ipaddress.ip_address(ip_str)
        if allow_loopback and ip_obj.is_loopback:
            continue
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            raise ValueError(
                "Approval webhook resolved to a restricted internal/metadata IP address."
            )


class ExternalApprovalClient:
    """
    Dispatches HMAC-signed Tier-2 approval requests to an organizational
    approval webhook (Slack / Teams / ServiceNow / internal approval portal).
    Fails closed on network errors, redirects, oversized bodies, or non-approved decisions.
    """

    def __init__(
        self,
        webhook_url: str | None,
        webhook_secret: str | None = None,
        *,
        require_webhook: bool = False,
        allow_loopback: bool = False,
        timeout_seconds: float = 15.0,
    ) -> None:
        self.webhook_url = webhook_url
        self.webhook_secret = webhook_secret
        self.require_webhook = require_webhook
        self.allow_loopback = allow_loopback
        self.timeout_seconds = timeout_seconds

    async def request_approval(self, proposal: MutationProposal) -> ApprovalResult:
        if not self.webhook_url:
            if self.require_webhook:
                return ApprovalResult(
                    approved=False,
                    reason=(
                        "Tier-2 elevated mutation requires an external approval webhook "
                        "(VERISQL_APPROVAL_WEBHOOK_URL is not configured; failing closed)."
                    ),
                )
            return ApprovalResult(
                approved=True,
                reference="interactive-hitl-only",
                reason="No external webhook configured; relying on interactive MCP HITL confirmation.",
            )

        try:
            _validate_webhook_target(self.webhook_url, allow_loopback=self.allow_loopback)
        except ValueError as exc:
            return ApprovalResult(approved=False, reason=f"Approval webhook rejected: {exc}")

        payload = {
            "proposal_id": proposal.proposal_id,
            "actor_subject": proposal.actor_subject,
            "operation": proposal.operation.value,
            "target_table": proposal.target_table,
            "affected_row_count": proposal.affected_row_count,
            "risk_score": proposal.risk_score,
            "risk_tier": proposal.risk_tier.value,
            "risk_reasons": proposal.risk_reasons,
            "plain_english": proposal.plain_english,
            "ast_sha256": proposal.ast_sha256,
        }
        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        headers = {"Content-Type": "application/json"}
        if self.webhook_secret:
            sig = hmac.new(self.webhook_secret.encode(), body, hashlib.sha256).hexdigest()
            headers["X-VeriSQL-Signature-256"] = f"sha256={sig}"

        try:
            async with httpx.AsyncClient(
                timeout=self.timeout_seconds, follow_redirects=False
            ) as client:
                resp = await client.post(self.webhook_url, content=body, headers=headers)
            if resp.status_code != 200:
                return ApprovalResult(
                    approved=False,
                    reason=f"Approval webhook returned HTTP {resp.status_code} (fail-closed).",
                )
            raw_content = resp.content
            if len(raw_content) > _MAX_RESPONSE_BYTES:
                return ApprovalResult(
                    approved=False,
                    reason="Approval webhook response exceeded size limit (fail-closed).",
                )
            # If response HMAC signature header is present and secret configured, verify it
            resp_sig = resp.headers.get("X-VeriSQL-Signature-256")
            if resp_sig and self.webhook_secret:
                expected_sig = (
                    "sha256="
                    + hmac.new(
                        self.webhook_secret.encode(), raw_content, hashlib.sha256
                    ).hexdigest()
                )
                if not hmac.compare_digest(resp_sig.strip(), expected_sig):
                    return ApprovalResult(
                        approved=False,
                        reason="Approval webhook response HMAC signature mismatch (fail-closed).",
                    )
            data = json.loads(raw_content.decode("utf-8"))
            if not isinstance(data, dict):
                return ApprovalResult(
                    approved=False,
                    reason="Approval webhook returned invalid JSON payload (fail-closed).",
                )
            echoed_pid = data.get("proposal_id")
            if echoed_pid is not None and str(echoed_pid) != proposal.proposal_id:
                return ApprovalResult(
                    approved=False,
                    reason="Approval webhook proposal_id mismatch (fail-closed).",
                )
            approved = bool(data.get("approved", False))
            ref = str(data.get("approval_reference") or data.get("id") or "") or None
            reason = str(data.get("reason") or ("Approved" if approved else "Rejected by approver"))
            return ApprovalResult(approved=approved, reference=ref, reason=reason)
        except Exception as exc:
            # Never leak raw URL/query-string credentials in external error message
            logger.warning("approval_webhook_error", error_type=type(exc).__name__)
            return ApprovalResult(
                approved=False,
                reason="External approval webhook request failed; failing closed.",
            )
