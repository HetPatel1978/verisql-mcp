"""Deterministic mutation risk scoring & tier classification."""

from __future__ import annotations

from dataclasses import dataclass, field

from verisql_mcp.models import OperationType, RiskTier

_HIGH_SENSITIVITY_COLUMNS = frozenset(
    {
        "salary",
        "ssn",
        "email",
        "department",
        "tenant_id",
        "role",
        "amount_due",
        "total_amount",
        "balance",
        "status",
    }
)


@dataclass(frozen=True)
class RiskAssessment:
    score: int
    tier: RiskTier
    reasons: list[str] = field(default_factory=list)
    requires_external_approval: bool = False


def assess_mutation_risk(
    *,
    operation: OperationType,
    affected_row_count: int,
    max_write_rows: int,
    tier_2_row_threshold: int,
    sensitive_target: bool,
    changed_columns: set[str] | None = None,
) -> RiskAssessment:
    """Deterministically score a write mutation (0-100) and classify its governance tier."""
    reasons: list[str] = []

    if affected_row_count > max_write_rows:
        reasons.append(
            f"Blast radius ({affected_row_count} rows) exceeds policy ceiling ({max_write_rows} rows)."
        )
        return RiskAssessment(
            score=100,
            tier=RiskTier.TIER_3_DENIED,
            reasons=reasons,
            requires_external_approval=False,
        )

    score = 0
    if operation == OperationType.DELETE:
        score += 40
        reasons.append("DELETE operation carries higher irreversibility risk (+40).")
    elif operation == OperationType.UPDATE:
        score += 20
        reasons.append("UPDATE modifies existing production records (+20).")
    elif operation == OperationType.INSERT:
        score += 15
        reasons.append("INSERT creates new database records (+15).")

    if sensitive_target:
        score += 25
        reasons.append("Target table is marked sensitive by governance policy (+25).")

    if affected_row_count > tier_2_row_threshold:
        score += 25
        reasons.append(
            f"Affected row count ({affected_row_count}) exceeds Tier-2 threshold ({tier_2_row_threshold}) (+25)."
        )
    elif affected_row_count > 1:
        score += 10
        reasons.append(f"Multi-row mutation affects {affected_row_count} rows (+10).")

    sens_cols = (changed_columns or set()).intersection(_HIGH_SENSITIVITY_COLUMNS)
    if sens_cols:
        score += 15
        reasons.append(f"Modifies high-impact column(s): {', '.join(sorted(sens_cols))} (+15).")

    score = min(100, max(0, score))

    requires_tier_2 = (
        score >= 60
        or affected_row_count > tier_2_row_threshold
        or (sensitive_target and operation == OperationType.DELETE)
    )

    if requires_tier_2:
        return RiskAssessment(
            score=score,
            tier=RiskTier.TIER_2_ELEVATED_WRITE,
            reasons=reasons,
            requires_external_approval=True,
        )

    return RiskAssessment(
        score=score,
        tier=RiskTier.TIER_1_LOW_WRITE,
        reasons=reasons,
        requires_external_approval=False,
    )
