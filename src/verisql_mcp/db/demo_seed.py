"""Realistic enterprise demo SQLite database seeder for VeriSQL MCP."""

from __future__ import annotations

from pathlib import Path

from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS departments (
        department_id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        cost_center TEXT NOT NULL,
        region TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS employees (
        employee_id INTEGER PRIMARY KEY,
        full_name TEXT NOT NULL,
        email TEXT NOT NULL UNIQUE,
        department TEXT NOT NULL,
        title TEXT NOT NULL,
        salary REAL NOT NULL,
        ssn TEXT NOT NULL,
        hire_date TEXT NOT NULL,
        FOREIGN KEY (department) REFERENCES departments(department_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS customers (
        customer_id INTEGER PRIMARY KEY,
        company_name TEXT NOT NULL,
        contact_name TEXT NOT NULL,
        email TEXT NOT NULL,
        segment TEXT NOT NULL,
        status TEXT NOT NULL,
        department TEXT NOT NULL,
        region TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (department) REFERENCES departments(department_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS orders (
        order_id INTEGER PRIMARY KEY,
        customer_id INTEGER NOT NULL,
        department TEXT NOT NULL,
        order_date TEXT NOT NULL,
        status TEXT NOT NULL,
        total_amount REAL NOT NULL,
        currency TEXT NOT NULL DEFAULT 'USD',
        notes TEXT,
        FOREIGN KEY (customer_id) REFERENCES customers(customer_id),
        FOREIGN KEY (department) REFERENCES departments(department_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS invoices (
        invoice_id INTEGER PRIMARY KEY,
        order_id INTEGER NOT NULL,
        customer_id INTEGER NOT NULL,
        department TEXT NOT NULL,
        issued_date TEXT NOT NULL,
        due_date TEXT NOT NULL,
        status TEXT NOT NULL,
        amount_due REAL NOT NULL,
        FOREIGN KEY (order_id) REFERENCES orders(order_id),
        FOREIGN KEY (customer_id) REFERENCES customers(customer_id),
        FOREIGN KEY (department) REFERENCES departments(department_id)
    )
    """,
)

SEED_STATEMENTS: tuple[str, ...] = (
    """
    INSERT OR IGNORE INTO departments (department_id, name, cost_center, region) VALUES
        ('sales', 'Enterprise Sales', 'CC-100', 'NA'),
        ('finance', 'Corporate Finance', 'CC-200', 'NA'),
        ('support', 'Customer Success', 'CC-300', 'EMEA')
    """,
    """
    INSERT OR IGNORE INTO employees (employee_id, full_name, email, department, title, salary, ssn, hire_date) VALUES
        (1, 'Alice Johnson', 'alice.johnson@acme.internal', 'sales', 'Account Executive', 145000.0, '123-45-6789', '2023-02-14'),
        (2, 'Bob Martinez', 'bob.martinez@acme.internal', 'sales', 'Sales Ops Analyst', 112000.0, '234-56-7890', '2024-06-01'),
        (3, 'Carol Chen', 'carol.chen@acme.internal', 'finance', 'Senior Controller', 175000.0, '345-67-8901', '2022-09-12'),
        (4, 'David Patel', 'david.patel@acme.internal', 'support', 'Success Manager', 118000.0, '456-78-9012', '2024-01-20')
    """,
    """
    INSERT OR IGNORE INTO customers (customer_id, company_name, contact_name, email, segment, status, department, region, created_at) VALUES
        (101, 'Acme Retail Ltd', 'Maya Lin', 'maya@acmeretail.example', 'enterprise', 'active', 'sales', 'NA', '2025-01-10'),
        (102, 'Globex Logistics', 'Liam Vance', 'liam@globex.example', 'mid_market', 'active', 'sales', 'NA', '2025-03-18'),
        (103, 'Initech Cloud', 'Nora Brooks', 'nora@initech.example', 'enterprise', 'churned', 'sales', 'EMEA', '2024-07-05'),
        (104, 'Soylent Foods', 'Omar Khan', 'omar@soylent.example', 'smb', 'active', 'finance', 'NA', '2025-06-22'),
        (105, 'Umbrella Bio', 'Elena Rostova', 'elena@umbrella.example', 'enterprise', 'active', 'support', 'EMEA', '2025-08-14')
    """,
    """
    INSERT OR IGNORE INTO orders (order_id, customer_id, department, order_date, status, total_amount, currency, notes) VALUES
        (1001, 101, 'sales', '2026-10-05', 'completed', 48000.00, 'USD', 'Annual platform renewal'),
        (1002, 101, 'sales', '2026-11-12', 'pending', 12500.00, 'USD', 'Q4 analytics add-on'),
        (1003, 102, 'sales', '2026-11-20', 'completed', 19500.00, 'USD', 'Standard seats'),
        (1004, 103, 'sales', '2026-09-01', 'cancelled', 31000.00, 'USD', 'Cancelled after contract end'),
        (1005, 104, 'finance', '2026-11-25', 'completed', 8400.00, 'USD', 'Finance module'),
        (1006, 105, 'support', '2026-12-01', 'pending', 27000.00, 'USD', 'Support SLA tier')
    """,
    """
    INSERT OR IGNORE INTO invoices (invoice_id, order_id, customer_id, department, issued_date, due_date, status, amount_due) VALUES
        (5001, 1001, 101, 'sales', '2026-10-06', '2026-11-05', 'paid', 48000.00),
        (5002, 1002, 101, 'sales', '2026-11-13', '2026-12-13', 'overdue', 12500.00),
        (5003, 1003, 102, 'sales', '2026-11-21', '2026-12-21', 'overdue', 19500.00),
        (5004, 1005, 104, 'finance', '2026-11-26', '2026-12-26', 'overdue', 8400.00),
        (5005, 1006, 105, 'support', '2026-12-02', '2027-01-01', 'open', 27000.00)
    """,
)


async def seed_demo_database(db_path: str | Path) -> Path:
    """Create and seed a realistic enterprise SQLite database at db_path."""
    target = Path(db_path).resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    url = f"sqlite+aiosqlite:///{target.as_posix()}"
    engine = create_async_engine(url)
    try:
        async with engine.begin() as conn:
            await conn.execute(text("PRAGMA foreign_keys = ON"))
            for stmt in SCHEMA_STATEMENTS:
                await conn.execute(text(stmt))
            for stmt in SEED_STATEMENTS:
                await conn.execute(text(stmt))
    finally:
        await engine.dispose()
    return target
