import { expect, type Page } from '@playwright/test';

export async function signInFixture(page: Page) {
  const username = process.env.AGENTSHIELD_E2E_USERNAME;
  const password = process.env.AGENTSHIELD_E2E_PASSWORD;
  const issuer = process.env.AGENTSHIELD_E2E_IDP_ORIGIN ?? 'http://localhost:8080';
  if (!username || !password) throw new Error('Configure the disposable Keycloak account environment variables.');
  await page.goto('/');
  await page.getByRole('button', { name: 'Continue with SSO' }).click();
  await page.waitForURL(url => url.origin === issuer && url.pathname.endsWith('/protocol/openid-connect/auth'));
  await page.locator('#username').fill(username);
  await page.locator('#password').fill(password);
  await page.locator('#kc-login').click();
  await expect(page.getByRole('heading', { name: 'Security overview' })).toBeVisible({ timeout: 20_000 });
}

export function observeFixtureConsole(page: Page) {
  const issues: string[] = [];
  const isConsoleRequest = (url: URL) => ['/api/v1/', '/v1/', '/health/'].some(prefix => url.pathname.startsWith(prefix));
  page.on('pageerror', error => issues.push(`Uncaught browser error (${error.name})`));
  page.on('console', message => {
    if (message.type() === 'error' && !message.text().startsWith('Failed to load resource:')) issues.push('Browser console error');
  });
  page.on('response', response => {
    const url = new URL(response.url());
    if (isConsoleRequest(url) && response.status() >= 400 && !(url.pathname === '/v1/auth/me' && response.status() === 401)) {
      issues.push(`${response.request().method()} ${url.pathname} returned ${response.status()}`);
    }
  });
  page.on('requestfailed', request => {
    const url = new URL(request.url());
    const failure = request.failure()?.errorText;
    if (isConsoleRequest(url) && failure !== 'net::ERR_ABORTED') issues.push(`${request.method()} ${url.pathname} failed`);
  });
  return issues;
}
