import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { chromium, expect } from '@playwright/test';
import { preview } from 'vite';

const root = fileURLToPath(new URL('../../', import.meta.url));
const config = await readFile(new URL('../../nginx.conf', import.meta.url), 'utf8');
const policy = config.match(/add_header Content-Security-Policy "([^"\r\n]+)" always;/)?.[1];
assert.ok(policy, 'Expected the console CSP in nginx.conf');

const tenant = { id: '10000000-0000-4000-8000-000000000001', name: 'Fixture Workspace' };
const profile = {
  id: '10000000-0000-4000-8000-000000000002', email: 'reviewer@example.test', full_name: 'Fixture Reviewer',
  is_superuser: false, active_role: 'AUDITOR', active_tenant_id: tenant.id, active_tenant_name: tenant.name,
  available_tenants: [tenant], permissions: ['audit:read'],
};
const metrics = {
  start: '2026-01-01T00:00:00Z', end: '2026-01-02T00:00:00Z', active_agents: null,
  monitored_executions: 0, blocked_executions: 0, pending_approvals: null, average_risk_score: null,
  detections: 1, detections_by_day: [{ day: '2026-01-01', count: 1 }], detections_by_severity: { LOW: 1 },
  detections_by_source: {}, execution_decisions: {}, policy_versions: 0, mean_scan_latency_ms: null,
};

const server = await preview({
  configFile: false,
  root,
  preview: { host: '127.0.0.1', port: 0, headers: { 'Content-Security-Policy': policy } },
});

let browser;
try {
  const address = server.httpServer.address();
  assert.ok(address && typeof address !== 'string');
  const origin = `http://127.0.0.1:${address.port}`;
  browser = await chromium.launch({ channel: process.env.AGENTSHIELD_CSP_BROWSER_CHANNEL, chromiumSandbox: true });
  const page = await browser.newPage();
  let signedIn = false;
  await page.route(`${origin}/v1/auth/me`, route => route.fulfill(
    signedIn ? { json: profile } : { status: 401, json: { detail: 'Signed out' } },
  ));
  await page.route(url => url.origin === origin && url.pathname === '/api/v1/console/overview',
    route => route.fulfill({ json: metrics }));
  await page.route(url => url.origin === origin && url.pathname === '/api/v1/events',
    route => route.fulfill({ json: { items: [], next_cursor: null } }));
  await page.addInitScript(() => {
    window.cspViolations = [];
    window.addEventListener('securitypolicyviolation', event => {
      window.cspViolations.push({ directive: event.effectiveDirective, resource: event.blockedURI });
    });
  });

  const response = await page.goto(origin);
  assert.equal(response?.headers()['content-security-policy'], policy);
  await expect(page.getByRole('button', { name: 'Continue with SSO' })).toBeVisible();
  await page.evaluate(() => document.fonts.ready);
  assert.deepEqual(await page.evaluate(() => window.cspViolations), []);

  signedIn = true;
  await page.reload();
  await expect(page.getByRole('heading', { name: 'Security overview' })).toBeVisible();
  await expect(page.getByRole('img', { name: 'Threat detections by UTC date' }).locator('canvas').first()).toBeVisible();
  await page.evaluate(() => document.fonts.ready);
  assert.deepEqual(await page.evaluate(() => window.cspViolations), []);

  await page.evaluate(() => {
    const script = document.createElement('script');
    script.textContent = 'window.fixtureInlineScriptRan = true';
    document.head.append(script);
  });
  await expect.poll(() => page.evaluate(() => window.cspViolations)).toContainEqual({
    directive: 'script-src-elem', resource: 'inline',
  });
  assert.equal(await page.evaluate(() => window.fixtureInlineScriptRan), undefined);
  console.log('Phase 15 CSP passed. Sign-in and the overview chart rendered, and the inline script was blocked.');
} finally {
  try {
    await browser?.close();
  } finally {
    await new Promise((resolve, reject) => server.httpServer.close(error => error ? reject(error) : resolve()));
  }
}
