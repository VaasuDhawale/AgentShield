import { randomUUID } from 'node:crypto';
import { expect, test } from '@playwright/test';
import { observeFixtureConsole, signInFixture } from '../fixtures/console-session';

test('real OIDC session, tenant data, authorized SSE and sign-out', async ({ page }) => {
  const issues = observeFixtureConsole(page);
  await signInFixture(page);
  await expect(page.getByText('Monitored executions', { exact: true })).toBeVisible();
  await page.getByRole('navigation', { name: 'Primary' }).getByRole('link', { name: 'AI Agents' }).click();
  await expect(page.getByRole('heading', { name: 'Registered agents' })).toBeVisible();
  const liveResponse = page.waitForResponse(response => new URL(response.url()).pathname === '/api/v1/events/stream');
  await page.getByRole('navigation', { name: 'Primary' }).getByRole('link', { name: 'Live Activity' }).click();
  const response = await liveResponse;
  expect(response.status()).toBe(200);
  expect(response.headers()['content-type']).toContain('text/event-stream');
  await expect(page.getByRole('button', { name: 'Pause' })).toBeEnabled();
  await page.getByRole('navigation', { name: 'Primary' }).getByRole('link', { name: 'Settings' }).click();
  await page.getByRole('button', { name: 'Sign out', exact: true }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Sign out', exact: true }).click();
  await expect(page.getByRole('button', { name: 'Continue with SSO' })).toBeVisible();
  expect((await page.request.get('/v1/auth/me')).status()).toBe(401);
  expect(issues).toEqual([]);
});

test('incident write persists after reload against the real stack', async ({ page }) => {
  test.skip(process.env.AGENTSHIELD_E2E_MUTATE !== '1', 'Enable writes only in a disposable test workspace.');
  const issues = observeFixtureConsole(page);
  await signInFixture(page);
  await page.getByRole('navigation', { name: 'Primary' }).getByRole('link', { name: 'Incident Management' }).click();
  await page.getByRole('button', { name: 'Create incident' }).click();
  const title = 'Fixture browser case ' + randomUUID();
  await page.getByRole('dialog').getByLabel('Title').fill(title);
  await page.getByRole('dialog').getByRole('button', { name: 'Create incident' }).click();
  await expect(page.getByRole('dialog', { name: title })).toBeVisible();
  await page.reload();
  await expect(page.getByRole('button', { name: title })).toBeVisible();
  await page.getByRole('button', { name: title }).click();
  const detail = page.getByRole('dialog', { name: title });
  await detail.getByLabel('Incident status').selectOption('INVESTIGATING');
  await detail.getByRole('button', { name: 'Save case changes' }).click();
  await page.getByRole('dialog', { name: 'Update incident' }).getByRole('button', { name: 'Save changes' }).click();
  await expect(detail.getByText('Case status: Investigating.')).toBeVisible();
  await page.reload();
  await expect(page.getByRole('row').filter({ hasText: title })).toContainText('Investigating');
  expect(issues).toEqual([]);
});
