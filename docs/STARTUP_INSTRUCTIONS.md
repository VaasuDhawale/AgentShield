# Secure deployment and operations

Run from the repository root with Docker Engine 28 or newer and Docker Compose v2. Installation and database changes require operator approval. The development profiles bind the console and Keycloak to loopback. The production example also binds its HTTPS listener to loopback by default. [Docker port publishing](https://docs.docker.com/engine/network/port-publishing/)

## Install local tools

### Windows PowerShell

~~~powershell
winget install --exact --id Docker.DockerDesktop
winget install --exact --id Python.Python.3.12
winget install --exact --id OpenJS.NodeJS.LTS
~~~

Start Docker Desktop with Linux containers and use a new PowerShell window. Check the active engine and tool versions. [Docker Desktop for Windows](https://docs.docker.com/desktop/setup/install/windows-install/)

~~~powershell
docker version
docker compose version
py -3.12 --version
node --version
~~~

### Ubuntu Linux

On Ubuntu 24.04, install the official Docker repository and Compose plugin. Use the Docker context assigned by your system administrator. [Docker Engine for Ubuntu](https://docs.docker.com/engine/install/ubuntu/)

~~~bash
sudo apt-get update
sudo apt-get install ca-certificates curl python3.12 python3.12-venv
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl --fail --show-error --silent --location https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
. /etc/os-release
sudo tee /etc/apt/sources.list.d/docker.sources >/dev/null <<EOF
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: $VERSION_CODENAME
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/docker.asc
EOF
sudo apt-get update
sudo apt-get install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
docker version
docker compose version
python3.12 --version
~~~

The frontend Docker build supplies its pinned Node runtime. For host frontend tests, use Node 22 or later, or use the container command in the testing section. [Official Node.js downloads](https://nodejs.org/en/download)

### macOS

With Homebrew already installed, install and start Docker Desktop. [Docker Desktop for macOS](https://docs.docker.com/desktop/setup/install/mac-install/)

~~~bash
brew install --cask docker
brew install python@3.12 node@22
export PATH="$(brew --prefix node@22)/bin:$PATH"
open -a Docker
docker version
docker compose version
python3.12 --version
node --version
~~~

## First startup and configuration

### Windows PowerShell

~~~powershell
py -3.12 scripts/bootstrap_dev.py
docker compose --profile development config --quiet
docker compose --profile development up -d --wait --wait-timeout 180 postgres redis keycloak
docker compose --profile development build
# Apply after approving the dedicated development database target.
docker compose --profile development run --rm --build migrate upgrade head
docker compose --profile development up -d --wait --wait-timeout 180 api executor worker frontend
py -3.12 scripts/check_development.py
~~~

### Linux and macOS

~~~bash
python3.12 scripts/bootstrap_dev.py
docker compose --profile development config --quiet
docker compose --profile development up -d --wait --wait-timeout 180 postgres redis keycloak
docker compose --profile development build
# Apply after approving the dedicated development database target.
docker compose --profile development run --rm --build migrate upgrade head
docker compose --profile development up -d --wait --wait-timeout 180 api executor worker frontend
python3.12 scripts/check_development.py
~~~

Open the console at http://127.0.0.1:3000. The API is also available through the proxy on port 8000. Open Keycloak at http://127.0.0.1:8080, sign into the local administration console as the bootstrap administrator, and create a development user in the AgentShield realm. Assign a unique password and a verified email for that account. A first verified sign-in creates its AgentShield workspace. Provision invitations and control realm membership before granting access in production.

The bootstrap script creates an exclusive local environment file. On Unix it uses mode 0600. On Windows it inherits the workspace ACL, so keep the checkout in a private account directory. The values provisioned on a PostgreSQL or Keycloak volume remain associated with that volume. Rerunning credential generation cannot rotate them. Keep the existing file for that stack and use the rotation procedure below.

The dispatcher receives the caller's existing agent credential at the same execution URL through the proxy. The API handles evaluation and administration. The private executor authenticates the original request, verifies live authority, checks exact action binding, consumes approval atomically, and only then dispatches an approved adapter. Keep verified MCP origins and credentials provisioned for the intended adapters. The worker periodically commits bounded approval expirations using the existing tenant-scoped transaction path.

## Optional profiles

Run these Docker commands from either shell.

~~~text
docker compose --profile local-ai up -d --wait ollama
docker compose -f docker-compose.yml -f docker-compose.observability.yml --profile observability up -d --wait
~~~

Ollama is a CPU-only development profile. Before startup place reviewed Ollama manifests and blobs in .agentshield/ollama. That directory is mounted read-only as the model store. Ollama shares the development API network namespace so the existing gateway can use its fixed loopback origin. The service binds to 127.0.0.1:11434 inside that namespace and has no host port. Keep this profile disabled for deployments that require strict separation between the model server and API.

Grafana is available at http://127.0.0.1:3001 with its locally generated credentials. Prometheus and the OpenTelemetry Collector have no host ports. The collector's health check validates its configuration. Use the API and Grafana status views to verify actual metrics and trace delivery. In production, set PRODUCTION_OTLP_HTTPS_ENDPOINT to an authorized private collector. If PRODUCTION_METRICS_ENABLED is true, mount OBSERVABILITY_METRICS_TOKEN and configure a private authenticated scraper.

## Stop, inspect logs, and troubleshoot

Docker commands are identical on Windows and Unix. Choose the same Compose file combination as startup.

~~~text
docker compose --profile development ps -a
docker compose --profile development logs --tail 150 api executor worker
docker compose --profile development logs --tail 100 postgres redis keycloak
docker compose --profile development run --rm --no-deps migrate heads
docker compose --profile development down
docker compose -f docker-compose.yml -f docker-compose.observability.yml --profile observability down
~~~

Down stops containers and keeps named data volumes. Stop the observability deployment with the full file combination. Include the local-ai profile when stopping a stack that started it.

~~~text
docker compose --profile local-ai down
~~~

Windows probes and port-conflict checks

~~~powershell
Invoke-RestMethod 'http://127.0.0.1:3000/health/ready'
Get-NetTCPConnection -LocalPort 3000,8000,8080 -ErrorAction SilentlyContinue | Select-Object LocalPort,State,OwningProcess
~~~

Linux and macOS probes and port-conflict checks

~~~bash
curl --fail --show-error http://127.0.0.1:3000/health/ready
lsof -nP -iTCP:3000 -iTCP:8000 -iTCP:8080 -sTCP:LISTEN
~~~

If the command docker version lacks a server section, start the configured engine and check docker context show. Run docker compose config --quiet to check required variables without printing interpolated credentials. A failed readiness probe keeps protected requests unavailable. For a missing table or role, check the migration output and database target before making changes. A 502 from the protected execution endpoint can indicate unavailable executor capacity or an indeterminate upstream outcome. Inspect the durable claim before considering a new approved action.

## Run tests

### Windows PowerShell

The requirements file below pins the Windows QA graph. Use a fresh Python 3.12 environment. Playwright may use installed Microsoft Edge.

~~~powershell
py -3.12 -m venv backend/.venv
backend/.venv/Scripts/python.exe -m pip install --only-binary=:all: -r backend/tests/requirements-phase16-win-py312.txt
Push-Location backend
./.venv/Scripts/python.exe -m pytest -q -rs
Pop-Location

Push-Location frontend
npm ci --ignore-scripts
npm --ignore-scripts test
npm --ignore-scripts run test:components
npm --ignore-scripts run lint
./node_modules/.bin/tsc.cmd --noEmit
npm --ignore-scripts run build
$env:AGENTSHIELD_QA_BROWSER_CHANNEL = 'msedge'
npm --ignore-scripts run test:e2e:qa
Pop-Location
~~~

When using a custom Python path, set AGENTSHIELD_QA_PYTHON to the absolute Python executable before starting the browser suite.

### Linux and macOS

On Linux use the hash-locked Python dependencies.

~~~bash
python3.12 -m venv backend/.venv
backend/.venv/bin/python -m pip install --only-binary=:all: --require-hashes -r backend/requirements-ci.txt
(cd backend && .venv/bin/python -m pytest -q -rs)
~~~

Use the same Linux wheel lock in Docker on macOS.

~~~bash
docker run --rm --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges \
  -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 \
  -v "$PWD/backend:/workspace/backend:ro" -v "$PWD/sdk:/workspace/sdk:ro" \
  -v "$PWD/examples:/workspace/examples:ro" -v "$PWD/evaluation:/workspace/evaluation:ro" \
  -w /workspace/backend python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 \
  sh -ec 'python -m venv /tmp/qa && /tmp/qa/bin/pip install --only-binary=:all: --require-hashes -r requirements-ci.txt && /tmp/qa/bin/python -m pytest -q -rs -p no:cacheprovider'
~~~

Host frontend tests require Node 22 or later. The Playwright gateway also needs a host Python 3.12 environment with the QA dependencies. The macOS container command above runs the backend suite independently. Use the hosted Linux browser job when a compatible host QA environment is unavailable.

~~~bash
cd frontend
npm ci --ignore-scripts
npm --ignore-scripts test
npm --ignore-scripts run test:components
npm --ignore-scripts run lint
./node_modules/.bin/tsc --noEmit
npm --ignore-scripts run build
# On a Linux host with the backend venv above
export AGENTSHIELD_QA_PYTHON="$PWD/../backend/.venv/bin/python"
./node_modules/.bin/playwright install --with-deps chromium
npm --ignore-scripts run test:e2e:qa
~~~

Stop any development stack using port 3000 or 8000 before running the dedicated Playwright fixture. The disposable PostgreSQL and Redis security checks use separate ports, role names, and a database target marker. The compose-and-recovery workflow uses freshly generated identities and performs a restore drill with a known tenant record. [Disposable service test procedure](TEST_REPORT.md)

## PostgreSQL backup and isolated restore

The development backup uses the read-only agentshield_backup role. That role can see rows across tenant boundaries for a complete snapshot. Keep dump files on encrypted storage, restrict access, record checksums through a trusted channel, and enforce retention. A snapshot contains application data and evidence. Keep the matching encryption keys and Keycloak backups separately in approved secret and identity systems. Redis sessions are disposable in the development configuration.

Both sequences create an exclusive archive and restore it only to a fresh, networkless PostgreSQL container. The drill checks the approved SHA-256, restores in a single transaction, verifies the requested Alembic revision, checks approval RLS and the application read grant, and reports the restored tenant count.

### Windows PowerShell

~~~powershell
$archive = Join-Path '.agentshield' ('agentshield-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.dump')
py -3.12 scripts/postgres_recovery.py backup --output $archive
if ($LASTEXITCODE -ne 0) { throw 'Backup failed' }
$sha = (Get-FileHash -Algorithm SHA256 -LiteralPath $archive).Hash.ToLowerInvariant()
$revision = (docker compose --profile development run --rm -T migrate heads | Select-Object -Last 1).Trim() -replace ' \(head\)$',''
# Run after approving the isolated restore drill.
py -3.12 scripts/postgres_recovery.py restore-drill --archive $archive --sha256 $sha --revision $revision --confirm-isolated
~~~

### Linux and macOS

~~~bash
archive=".agentshield/agentshield-$(date -u +%Y%m%dT%H%M%SZ).dump"
python3.12 scripts/postgres_recovery.py backup --output "$archive" || exit 1
sha="$(python3.12 -c 'import hashlib,sys; f=open(sys.argv[1],"rb"); print(hashlib.file_digest(f,"sha256").hexdigest())' "$archive")"
revision="$(docker compose --profile development run --rm -T migrate heads | sed -n 's/ (head)$//p')"
# Run after approving the isolated restore drill.
python3.12 scripts/postgres_recovery.py restore-drill --archive "$archive" --sha256 "$sha" --revision "$revision" --confirm-isolated
~~~

If an earlier development volume has no backup role, have its DBA provision the role and grants before exporting. Existing volumes do not rerun initialization. For managed PostgreSQL, use encrypted provider backups and a dedicated read-only backup identity. For a portable snapshot, run a matching PostgreSQL client with TLS verification and a protected password file. [PostgreSQL backup options](https://www.postgresql.org/docs/16/app-pgdump.html)

~~~powershell
$env:PGSSLMODE = 'verify-full'
$env:PGSSLROOTCERT = $env:AGENTSHIELD_POSTGRES_CA
$env:PGPASSFILE = $env:AGENTSHIELD_POSTGRES_PASSFILE
pg_dump --no-password --host $env:AGENTSHIELD_POSTGRES_HOST --username agentshield_backup --dbname $env:AGENTSHIELD_POSTGRES_DB --format=custom --file $env:AGENTSHIELD_BACKUP_FILE
~~~

~~~bash
PGSSLMODE=verify-full PGSSLROOTCERT="$AGENTSHIELD_POSTGRES_CA" PGPASSFILE="$AGENTSHIELD_POSTGRES_PASSFILE" \
  pg_dump --no-password --host "$AGENTSHIELD_POSTGRES_HOST" --username agentshield_backup \
  --dbname "$AGENTSHIELD_POSTGRES_DB" --format=custom --file "$AGENTSHIELD_BACKUP_FILE"
~~~

Managed restores need the source roles and extensions provisioned on the isolated target. Test storage key availability, backup retention, point-in-time restore and verification using your provider's private recovery network before relying on the backup.

## Production HTTPS example

Copy .env.production.example to .env.production and fill in the approved DNS names, private file paths, and repository and digest pairs. Use the production frontend target and the runtime, executor, and worker backend targets. Entries take the 64 lowercase hexadecimal characters after sha256:. The Compose file uses digest-only image references and defaults to a loopback listener.

- Provision managed PostgreSQL, Redis, and Keycloak on private networks. Supply their CA files as postgres.pem, redis.pem, and keycloak.pem. Give the application a restricted Redis ACL account and a PostgreSQL runtime role subject to row-level security.
- Supply SECRET_KEY, POSTGRES_PASSWORD, REDIS_PASSWORD, KEYCLOAK_CLIENT_SECRET, and CREDENTIAL_KEYS as separate files in the secret directory. The JWT map can be supplied through KEYCLOAK_JWT_PUBLIC_KEYS. Configure the active AES key ID in the production environment file. Use a separate migration secret mount containing its own database password. The runtime mount must have access limited to the container identity and the secret provider.
- Supply fullchain.pem and privkey.pem for the console. Supply the internal issuing CA as upstream-ca.pem at the proxy. Give the API and executor separate server certificates with DNS SAN api and executor respectively. Each service's TLS mount contains fullchain.pem, privkey.pem, and ca.pem. Give UID/GID 10001 read access to the backend mounts and grant the unprivileged Nginx identity read access to the proxy TLS mount.
- Configure the Keycloak browser client with the exact HTTPS console callback and correct issuer, audience, and public signing keys. Limit Keycloak administrative endpoints to a private administration path. Deploy SSO membership controls appropriate to the realm.
- Apply an external egress policy for the API, executor, and worker networks. Permit only their required TLS dependencies and reviewed upstreams. Compose private bridges establish process boundaries inside one host. Use a network firewall or a NetworkPolicy-capable production platform for destination enforcement. [Production network policy baseline](../infrastructure/docker/production-network-policies.yaml)

Use these commands from either shell only after the deployment target and migration are approved.

~~~text
docker compose --env-file .env.production -f docker-compose.production.yml --profile production-example config --quiet
docker compose --env-file .env.production -f docker-compose.production.yml --profile production-example run --rm migrate heads
docker compose --env-file .env.production -f docker-compose.production.yml --profile production-example run --rm migrate upgrade head
docker compose --env-file .env.production -f docker-compose.production.yml --profile production-example up -d --wait
docker compose --env-file .env.production -f docker-compose.production.yml --profile production-example ps
docker compose --env-file .env.production -f docker-compose.production.yml --profile production-example logs --tail 150 frontend api executor worker
docker compose --env-file .env.production -f docker-compose.production.yml --profile production-example down
~~~

The frontend verifies upstream service names and the internal CA. Public traffic terminates HTTPS at the proxy. Metrics and service administration remain private, and the console readiness detail requires system status permission. Production dependencies have no published ports in this example.

## Credential rotation and rollback

1. Create the replacement credential through the responsible secret manager or database administrator. For PostgreSQL or Redis, coordinate the server-side ACL/password change and the client rollout. Test connections from a canary before revoking the old login.
2. Rotate encryption keys using overlap. Add the new key alongside the old keys, switch the active ID on every replica, and re-encrypt or retire dependent ciphertext before removing old keys. Keep the legacy application secret available while legacy data or sessions depend on it.
3. For Keycloak, update the signing key map while both key IDs are accepted, then retire the original key after existing access tokens expire. Rotate the confidential client secret with a planned session and callback check. Replace TLS certificates with overlapping trusted CA material and restart the affected services.
4. For rollback, check the restored snapshot and previous image digests against the current schema. Roll back to the approved image set when schema compatibility was tested. For an incompatible schema, restore the approved recovery point into an isolated private database, verify tenant boundaries and claims, then cut over under operator control. Reconcile any interrupted execution or webhook before considering a new approval. [Security recovery procedures](SECURITY_AUDIT.md)

## GitHub CI and cloud identity

Pull requests run with read-only repository access apart from the permissions needed for CodeQL upload where supported. No deployment credential is passed to pull request jobs. Set AGENTSHIELD_CODE_SECURITY=true only for a private repository with the corresponding GitHub features enabled. The image job publishes scanner results, CycloneDX SBOMs, and checksummed image archives as GitHub Actions artifacts. Cloud registry publishing and deployment are separate authorization decisions.

To enable build attestation for protected main pushes on a supported repository, set AGENTSHIELD_ATTESTATIONS=true. The attestation job receives a short-lived GitHub OIDC identity only after its required jobs pass. If you later authorize deployment, configure your provider to trust the GitHub OIDC issuer and the specific repository and protected environment claims. Limit the resulting role to the intended deployment audience and resources. Keep id-token write permission in that protected job and require an environment reviewer. [GitHub OIDC](https://docs.github.com/en/actions/concepts/security/openid-connect) · [Build attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations)

Review Dependabot updates for the manifest, lock and digest changes together. Inspect configured Ruff and mypy gates when assessing release readiness. Container scanning uses published advisory data and should remain a release gate.

## Phase 17 verification

| Check | Result |
|---|---|
| Backend regression suite | 243 passed, 2 skipped, and 4 Starlette deprecation warnings on Python 3.12.10. The skipped tests require disposable PostgreSQL and Redis. New tests cover executor authentication and replay denial, worker expiry, mounted JWT keys, credential generation, and backup restore guards. |
| Frontend | 7 Node HTTP tests, 4 Vitest component tests, and 5 Playwright Edge tests passed. ESLint, TypeScript with unused checks, and the Vite production build passed. |
| Local static deployment checks | Parsed the Compose and workflow YAML, checked the 21 full Action references, base image digests, production port isolation, and direct Python pins. Bash parsed all 20 workflow command blocks. The Linux wheel lock was resolved in dry-run mode for amd64 and arm64. |
| Backend static checks | Ruff passed on the API factory, executor routes, worker, and deployment scripts. Strict mypy passed on the worker module. Repository-wide Ruff and mypy returned 181 findings and 428 errors, respectively. |
| Docker and recovery | Docker was unavailable on the local Windows host. Container builds, network connectivity, live PostgreSQL restoration, and remote GitHub Actions gates still require execution on a Docker-capable runner. The restore-guard tests exercised archive validation and container cleanup at the CLI boundary. |

The local pytest run used the existing isolated interpreter from the backend directory. The command below repeats that run when the same environment is present.

~~~powershell
.\.venv-phase16\env\Scripts\python.exe -m pytest -q -rs -p no:cacheprovider
~~~

### Phase 17 file inventory

- Runtime and tests: `backend/app/main.py`, `backend/app/api/v1/executions.py`, `backend/app/core/config.py`, `backend/app/worker.py`, `backend/tests/test_deployment_roles.py`, `backend/tests/test_deployment_scripts.py`, `backend/tests/fixtures/FIXTURE_phase16_services.yml`, `backend/tests/fixtures/FIXTURE_phase17_restore_seed.sql`, `frontend/playwright.phase16.config.ts`.
- Images and topology: `backend/Dockerfile`, `backend/requirements-runtime.txt`, `backend/requirements-ci.txt`, `frontend/Dockerfile`, `frontend/nginx.conf`, `frontend/nginx.production.conf`, `docker-compose.yml`, `docker-compose.observability.yml`, `docker-compose.production.yml`.
- Bootstrap and recovery: `scripts/bootstrap_dev.py`, `scripts/check_development.py`, `scripts/postgres_recovery.py`, `infrastructure/docker/init-db.sql`, `.env.example`, `.env.production.example`, `.gitignore`, `.dockerignore`.
- CI and docs: `.github/workflows/ci.yml`, `.github/dependabot.yml`, `README.md`, `docs/STARTUP_INSTRUCTIONS.md`.
