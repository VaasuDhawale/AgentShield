FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS dependencies

WORKDIR /build
COPY requirements-runtime.txt .
RUN python -m venv /opt/agentshield \
    && /opt/agentshield/bin/python -m pip install --disable-pip-version-check --no-cache-dir \
        --only-binary=:all: --require-hashes -r requirements-runtime.txt \
    && /opt/agentshield/bin/python -m pip check

FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS base

WORKDIR /app
RUN groupadd -g 10001 agentshield \
    && useradd -u 10001 -g agentshield -s /sbin/nologin --no-create-home agentshield
COPY --from=dependencies /opt/agentshield /opt/agentshield
COPY app/ ./app/
ENV PATH=/opt/agentshield/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ENVIRONMENT=production
USER 10001:10001
STOPSIGNAL SIGTERM

FROM base AS worker
HEALTHCHECK --interval=15s --timeout=3s --start-period=30s --retries=3 \
    CMD ["python", "-c", "import time; from pathlib import Path; raise SystemExit(time.time() - Path('/tmp/agentshield-worker-ready').stat().st_mtime > 45)"]
CMD ["python", "-m", "app.worker"]

FROM base AS executor
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=6s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health/ready', timeout=5).close()"]
ENTRYPOINT ["uvicorn", "app.main:create_executor", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-access-log", "--no-server-header", "--no-proxy-headers", "--limit-concurrency", "64", "--timeout-keep-alive", "5", "--timeout-graceful-shutdown", "45"]

FROM base AS runtime
COPY migrations/ ./migrations/
COPY alembic.ini ./
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=6s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health/ready', timeout=5).close()"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log", "--no-server-header", "--no-proxy-headers", "--limit-concurrency", "128", "--timeout-keep-alive", "5", "--timeout-graceful-shutdown", "45"]
