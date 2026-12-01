# Phase 13 console integration

The console uses generated `ApiSchemas` and `ApiPaths` for request contracts. `frontend/src/services/http.ts` resolves typed route parameters, preserves same-origin credentials, and attaches CSRF and workspace headers. Runtime response validators project the fields used by the console. Request bodies are validated by the backend’s Pydantic models. Generate types again whenever a router or schema changes.

```powershell
Set-Location 'P:\AgentShield\backend'
python -B scripts/generate_api_types.py
python -B scripts/generate_api_types.py --check
```

TanStack Query keys include the active workspace and request parameters. Session expiry, logout, and workspace changes dispose of the cache and abort in-flight workspace requests. A read can retry once after a transient connection or server error. Mutations submit once and invalidate related queries after confirmation. A live event stream resumes from its last validated event ID. The stream stops on permission loss and clears its retained events.

The browser stores the appearance preference and short-lived OIDC state. The PKCE verifier, access token, and refresh token stay on the server. The gateway resolves the identity through Keycloak UserInfo and requires a verified email before linking a pending invitation. It binds the membership lookup to the verified subject. The PostgreSQL migration adds an own-membership read policy and persists the canonical role records.

## Windows startup

Use a disposable local stack for browser acceptance. Install Docker Desktop and Node before following these commands. Prepare an ignored `.env` from `.env.example` with distinct PostgreSQL passwords, a Redis password, a Keycloak administrator password, and a generated Keycloak client secret. The Keycloak realm import reads that client secret from its environment. Update an existing realm’s `agentshield-api` client separately to match the `.env` client secret and the exact `http://127.0.0.1:3000/auth/callback` redirect. [Keycloak realm import documentation](https://www.keycloak.org/server/importExport)

After approval to install dependencies, run the migration, and start the stack:

```powershell
Set-Location 'P:\AgentShield\frontend'
npm install --ignore-scripts
npm exec -- playwright install chromium

Set-Location 'P:\AgentShield'
docker compose up -d --wait postgres redis keycloak
docker compose build api

$agentShieldPriorPassword = $env:POSTGRES_PASSWORD
$agentShieldMigrationPassword = Read-Host 'POSTGRES_MIGRATOR_PASSWORD from the local .env' -AsSecureString
try {
    $env:POSTGRES_PASSWORD = [Net.NetworkCredential]::new('', $agentShieldMigrationPassword).Password
    docker compose run --rm --no-deps -e POSTGRES_USER=agentshield_migrator api alembic upgrade head
    if ($LASTEXITCODE -ne 0) { throw 'AgentShield database migration failed.' }
} finally {
    $env:POSTGRES_PASSWORD = $agentShieldPriorPassword
    $agentShieldMigrationPassword.Dispose()
}

docker compose up -d --build --wait api frontend
```

Open `http://127.0.0.1:3000`. The public browser IdP URL is `http://localhost:8080` by default. The API contacts Keycloak over the Compose network. Create a verified disposable account in the imported realm before the first sign-in. The account needs a workspace role with audit, agent read, and incident permissions for the corresponding acceptance checks.

Run Playwright against this stack from a PowerShell session with `AGENTSHIELD_E2E_USERNAME` and `AGENTSHIELD_E2E_PASSWORD` supplied through the process environment. Set `AGENTSHIELD_E2E_MUTATE=1` only for a disposable workspace to enable persistence testing. The suite checks real SSO, authenticated SSE, session revocation, and incident persistence across page reloads. It records error categories and statuses without retaining browser traces or credentials.

```powershell
Set-Location 'P:\AgentShield\frontend'
npm test
npm run lint
npm run build
npm run test:e2e
```

## Acceptance status

- Six frontend HTTP tests passed. The central HTTP client and the generated OpenAPI types passed a strict compiler check. The project-wide type check and bundle require the workspace dependencies.
- The backend suite completed with 183 passed, two skipped, and two warnings. Console regressions cover one-time OIDC state, verified account linkage, tenant switching, CSRF, CORS, incident persistence, audit evidence, and tenant isolation using HTTP and SQLite fixtures.
- Real PostgreSQL migration and row-level security, Redis, Keycloak, production build, browser events, and Playwright are pending. The host has no available Docker or PostgreSQL runtime and project dependency installation still requires approval.
- Analytics use persisted execution and detection records within the selected timestamp window. Historical risk rows have no execution foreign key. The topology displays registered agent/model relationships, and the console’s audit display shows stored hashes. Broader topology and external checkpoint verification need additional contracts.
