# Multi-stage, hardened, non-root production container for VeriSQL MCP
FROM python:3.13-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN pip install --upgrade pip \
    && pip install ".[postgres,mysql]" \
    && pip uninstall -y pip

# ---- Runtime stage ----
FROM python:3.13-slim AS runtime

LABEL org.opencontainers.image.title="VeriSQL MCP" \
      org.opencontainers.image.description="Zero-trust Text-to-SQL and two-phase safe database mutation MCP server" \
      org.opencontainers.image.source="https://github.com/HetPatel1978/verisql-mcp" \
      org.opencontainers.image.licenses="Apache-2.0" \
      io.modelcontextprotocol.server.name="io.github.HetPatel1978/verisql-mcp"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME="/tmp" \
    PATH="/opt/venv/bin:$PATH" \
    VERISQL_TRANSPORT="streamable-http" \
    VERISQL_HOST="0.0.0.0" \
    VERISQL_PORT="8000" \
    VERISQL_AUTH_MODE="oauth2" \
    VERISQL_AUDIT_DATABASE_URL="sqlite+aiosqlite:////data/verisql_audit.db"

RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/* \
    && rm -rf /usr/local/lib/python3.13/site-packages/pip* \
              /usr/local/lib/python3.13/site-packages/setuptools* \
              /usr/local/lib/python3.13/site-packages/wheel* \
              /usr/local/bin/pip* \
    && groupadd --gid 10001 verisql \
    && useradd --uid 10001 --gid verisql --shell /usr/sbin/nologin --no-create-home verisql

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
COPY LICENSE ./LICENSE
COPY examples ./examples

RUN chmod -R a-w /app \
    && mkdir -p /data \
    && chown 10001:10001 /data

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import os, sys, urllib.request; r = urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"VERISQL_PORT\", \"8000\")}/healthz', timeout=3); sys.exit(0 if r.status == 200 else 1)"

ENTRYPOINT ["verisql-mcp"]
CMD ["serve"]
