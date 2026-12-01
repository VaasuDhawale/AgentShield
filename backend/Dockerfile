# Use the same glibc and Python build for the locked wheels and every runtime target.
FROM cgr.dev/chainguard/wolfi-base@sha256:f451ed0bb366a673c00f8c785c525714aee443096c7e2376b7b98aa0b74c88d7 AS python
RUN apk add --no-cache 'python-3.12=3.12.16_git20261116-r0' libstdc++

FROM python AS dependencies

WORKDIR /build
COPY requirements-runtime.txt .
RUN python3.12 -m venv /build/installer \
    && python3.12 -m venv --without-pip /opt/agentshield \
    && /build/installer/bin/python -m pip --python /opt/agentshield/bin/python \
        install --disable-pip-version-check --no-cache-dir \
        --only-binary=:all: --require-hashes -r requirements-runtime.txt \
    && /build/installer/bin/python -m pip --python /opt/agentshield/bin/python check

FROM python AS base

WORKDIR /app
RUN addgroup -g 10001 agentshield \
    && adduser -D -H -u 10001 -G agentshield -s /sbin/nologin agentshield
COPY --from=dependencies /opt/agentshield /opt/agentshield
COPY app/ ./app/
ENV PATH=/opt/agentshield/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ENVIRONMENT=production
USER 10001:10001
RUN --network=none python -c "import importlib.util, ssl, asyncpg, pydantic_core, spacy; assert importlib.util.find_spec('pip') is None"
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
