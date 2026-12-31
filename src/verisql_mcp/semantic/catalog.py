"""Declarative Semantic Layer (metrics, business rules, synonyms, and verified joins)."""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator


class ColumnSemantics(BaseModel):
    model_config = ConfigDict(extra="forbid")

    description: str = ""
    synonyms: list[str] = Field(default_factory=list)
    allowed_values: list[str] = Field(default_factory=list)
    pii: bool = False


class TableSemantics(BaseModel):
    model_config = ConfigDict(extra="forbid")

    description: str = ""
    synonyms: list[str] = Field(default_factory=list)
    owner_team: str = ""
    business_rules: list[str] = Field(default_factory=list)
    columns: dict[str, ColumnSemantics] = Field(default_factory=dict)

    @field_validator("columns", mode="after")
    @classmethod
    def _lower_columns(cls, value: dict[str, ColumnSemantics]) -> dict[str, ColumnSemantics]:
        return {k.lower(): v for k, v in value.items()}


class VerifiedJoin(BaseModel):
    model_config = ConfigDict(extra="forbid")

    left_table: str
    right_table: str
    on_clause: str
    join_type: str = "INNER"
    description: str = ""


class BusinessMetric(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    display_name: str
    description: str
    synonyms: list[str] = Field(default_factory=list)
    sql_expression: str
    base_tables: list[str] = Field(default_factory=list)
    default_filters: list[str] = Field(default_factory=list)
    grain: str = ""


class SemanticCatalog(BaseModel):
    """Organization-curated semantic metadata that closes the NL2SQL semantic gap."""

    model_config = ConfigDict(extra="forbid")

    version: str = "1.0"
    organization: str = "Acme Enterprise"
    tables: dict[str, TableSemantics] = Field(default_factory=dict)
    verified_joins: list[VerifiedJoin] = Field(default_factory=list)
    metrics: list[BusinessMetric] = Field(default_factory=list)
    glossary_notes: list[str] = Field(default_factory=list)

    @field_validator("tables", mode="after")
    @classmethod
    def _lower_tables(cls, value: dict[str, TableSemantics]) -> dict[str, TableSemantics]:
        return {k.lower(): v for k, v in value.items()}


def load_semantic_catalog(path: Path | None) -> SemanticCatalog:
    if path is None:
        return default_demo_semantic_catalog()
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"Semantic layer file not found: {path}")
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Semantic layer file {path} must be a YAML mapping")
    return SemanticCatalog.model_validate(raw)


def default_demo_semantic_catalog() -> SemanticCatalog:
    return SemanticCatalog(
        version="1.0",
        organization="Acme Enterprise Demo",
        tables={
            "departments": TableSemantics(
                description="Organizational business units and regional cost centers.",
                synonyms=["teams", "business units", "divisions"],
                owner_team="Finance",
                columns={
                    "department_id": ColumnSemantics(
                        description="Canonical department code",
                        allowed_values=["sales", "finance", "support"],
                    )
                },
            ),
            "customers": TableSemantics(
                description="B2B customer accounts managed by enterprise teams.",
                synonyms=["clients", "accounts", "buyers", "companies"],
                owner_team="Sales Ops",
                business_rules=[
                    "Active customers have status = 'active'.",
                    "Churned customers have status = 'churned'.",
                ],
                columns={
                    "segment": ColumnSemantics(
                        description="Account market segment",
                        synonyms=["tier", "size"],
                        allowed_values=["enterprise", "mid_market", "smb"],
                    ),
                    "status": ColumnSemantics(
                        description="Account lifecycle status",
                        allowed_values=["active", "churned"],
                    ),
                    "email": ColumnSemantics(description="Primary contact email", pii=True),
                },
            ),
            "orders": TableSemantics(
                description="Customer purchase orders and booked contract value.",
                synonyms=["bookings", "purchases", "deals", "sales orders"],
                owner_team="Sales Ops",
                business_rules=[
                    "Recognized revenue only counts orders with status = 'completed'.",
                    "Cancelled orders must be excluded from revenue totals.",
                ],
                columns={
                    "status": ColumnSemantics(
                        description="Order fulfillment state",
                        allowed_values=["completed", "pending", "cancelled"],
                    ),
                    "total_amount": ColumnSemantics(
                        description="Order total in currency units",
                        synonyms=["revenue", "amount", "value", "bookings"],
                    ),
                },
            ),
            "invoices": TableSemantics(
                description="Billing invoices tied to orders and customers.",
                synonyms=["bills", "receivables", "ar", "payments"],
                owner_team="Finance",
                business_rules=[
                    "Overdue receivables have status = 'overdue'.",
                    "Escalated invoices have status = 'escalated'.",
                ],
                columns={
                    "status": ColumnSemantics(
                        description="Invoice payment state",
                        allowed_values=["paid", "open", "overdue", "escalated"],
                    ),
                    "amount_due": ColumnSemantics(
                        description="Invoice balance in USD",
                        synonyms=["balance", "receivable", "unpaid amount"],
                    ),
                },
            ),
            "employees": TableSemantics(
                description="Internal staff directory (salary and SSN restricted to HR/Admins).",
                synonyms=["staff", "personnel", "workers", "team members"],
                owner_team="People Ops",
                columns={
                    "ssn": ColumnSemantics(description="Social Security Number", pii=True),
                    "salary": ColumnSemantics(description="Annual base compensation", pii=True),
                    "email": ColumnSemantics(description="Corporate email", pii=True),
                },
            ),
        },
        verified_joins=[
            VerifiedJoin(
                left_table="orders",
                right_table="customers",
                on_clause="orders.customer_id = customers.customer_id",
                join_type="INNER",
                description="Links each order to its purchasing customer account.",
            ),
            VerifiedJoin(
                left_table="invoices",
                right_table="orders",
                on_clause="invoices.order_id = orders.order_id",
                join_type="INNER",
                description="Links each invoice to its originating order.",
            ),
            VerifiedJoin(
                left_table="invoices",
                right_table="customers",
                on_clause="invoices.customer_id = customers.customer_id",
                join_type="INNER",
                description="Links each invoice directly to the billed customer.",
            ),
            VerifiedJoin(
                left_table="customers",
                right_table="departments",
                on_clause="customers.department = departments.department_id",
                join_type="INNER",
                description="Links customer accounts to owning department.",
            ),
        ],
        metrics=[
            BusinessMetric(
                name="recognized_revenue",
                display_name="Recognized Revenue",
                description="Total USD value of completed customer orders (excludes pending and cancelled).",
                synonyms=["revenue", "sales", "completed revenue", "booked revenue"],
                sql_expression="SUM(orders.total_amount)",
                base_tables=["orders"],
                default_filters=["orders.status = 'completed'"],
                grain="order",
            ),
            BusinessMetric(
                name="overdue_receivables",
                display_name="Overdue Receivables (AR)",
                description="Total unpaid USD balance across overdue invoices.",
                synonyms=["overdue balance", "unpaid invoices", "past due", "ar"],
                sql_expression="SUM(invoices.amount_due)",
                base_tables=["invoices"],
                default_filters=["invoices.status = 'overdue'"],
                grain="invoice",
            ),
            BusinessMetric(
                name="active_customer_count",
                display_name="Active Customer Count",
                description="Distinct count of customer accounts currently in active status.",
                synonyms=["active clients", "active accounts", "customer count"],
                sql_expression="COUNT(DISTINCT customers.customer_id)",
                base_tables=["customers"],
                default_filters=["customers.status = 'active'"],
                grain="customer",
            ),
        ],
        glossary_notes=[
            "All monetary values in demo tables are denominated in USD unless currency says otherwise.",
            "Department RLS is enforced automatically by VeriSQL based on the user's verified identity.",
        ],
    )
