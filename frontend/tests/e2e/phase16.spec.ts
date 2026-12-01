import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import { observeFixtureConsole } from '../fixtures/console-session';

async function signInToLocalFixture(page: Page, account: 'admin' | 'viewer-0') {
  await page.goto('/');
  await expect(page.getByRole('button', { name: 'Continue with SSO' })).toBeVisible();
  const flow = await page.request.get('/v1/auth/login', { params: { redirect_uri: new URL('/auth/callback', page.url()).href } });
  expect(flow.ok()).toBe(true);
  const { state } = await flow.json();
  const callback = await page.request.post('/v1/auth/callback', { data: { code: `fixture-phase16-${account}`, state } });
  expect(callback.ok()).toBe(true);
  await page.reload();
  await expect(page.getByRole('heading', { name: 'Security overview' })).toBeVisible();
}

async function expectAccessible(page: Page) {
  const scan = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations.flatMap(item => item.nodes.map(node => ({
    id: item.id, target: node.target, failure: node.failureSummary,
  })))).toEqual([]);
}

test('keyboard search navigates to an accessible filtered agent page', async ({ page }) => {
  const issues = observeFixtureConsole(page);
  await signInToLocalFixture(page, 'admin');
  await page.getByRole('button', { name: /Search workspace/ }).focus();
  await page.keyboard.press('Control+k');
  const search = page.getByRole('dialog', { name: 'Search workspace' });
  await search.getByLabel('Find a page').fill('AI Agents');
  await search.getByRole('button', { name: 'AI Agents' }).press('Enter');
  await expect(page.getByRole('heading', { name: 'Registered agents' })).toBeVisible();
  const filter = page.getByRole('searchbox', { name: 'Search agents on this page' });
  await filter.fill('Fixture agent 2');
  await expect(page.getByRole('row', { name: /Fixture agent 2/ })).toBeVisible();
  await expect(page.getByRole('row', { name: /Fixture agent 0/ })).toHaveCount(0);
  await expectAccessible(page);
  expect(issues).toEqual([]);
});

test('incident form validates required input, persists and filters through the gateway', async ({ page }) => {
  const issues = observeFixtureConsole(page);
  await signInToLocalFixture(page, 'admin');
  await page.getByRole('navigation', { name: 'Primary' }).getByRole('link', { name: 'Incident Management' }).click();
  const create = page.getByRole('button', { name: 'Create incident' });
  await create.press('Enter');
  const editor = page.getByRole('dialog', { name: 'Create incident' });
  const title = editor.getByLabel('Title');
  await expect(title).toBeFocused();
  await expectAccessible(page);
  await title.press('Escape');
  await expect(create).toBeFocused();
  await create.press('Enter');
  await expect(title).toBeFocused();
  await editor.getByRole('button', { name: 'Create incident' }).click();
  expect(await title.evaluate((input: HTMLInputElement) => input.validity.valueMissing)).toBe(true);
  const name = 'Synthetic Phase 16 incident';
  await title.fill(name);
  await editor.getByLabel('Description').fill('Isolated checkout for browser regression.');
  await editor.getByRole('button', { name: 'Create incident' }).click();
  await expect(page.getByRole('dialog', { name })).toBeVisible();
  await page.reload();
  const incident = page.getByRole('button', { name, exact: true });
  await expect(incident).toBeVisible();
  const status = page.getByRole('combobox', { name: 'Status', exact: true });
  await status.selectOption('RESOLVED');
  await expect(incident).toHaveCount(0);
  await status.selectOption('OPEN');
  await expect(incident).toBeVisible();
  expect(issues).toEqual([]);
});

test('mobile navigation restores focus and viewer privileges apply to deep links', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await signInToLocalFixture(page, 'viewer-0');
  const menu = page.getByRole('button', { name: 'Open navigation' });
  await menu.press('Enter');
  const primary = page.getByRole('navigation', { name: 'Primary' });
  await expect(primary).toBeVisible();
  await expect(primary.getByRole('link', { name: 'AI Agents' })).toBeVisible();
  await expect(primary.getByRole('link', { name: 'Users & Roles' })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Close menu' })).toBeFocused();
  await expectAccessible(page);
  await page.keyboard.press('Escape');
  await expect(menu).toHaveAttribute('aria-expanded', 'false');
  await expect(menu).toBeFocused();
  await page.goto('/users');
  await expect(page.getByText('Insufficient permission', { exact: true })).toBeVisible();
  expect((await page.request.get('/v1/tenants/current/members')).status()).toBe(403);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
});

test('authorized live activity opens an event stream and sign-out revokes the session', async ({ page }) => {
  await signInToLocalFixture(page, 'admin');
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
});

test('measure loaded console rendering on the synthetic workspace', async ({ page }) => {
  await signInToLocalFixture(page, 'admin');
  const devtools = await page.context().newCDPSession(page);
  await devtools.send('Performance.enable');
  const samples = [];
  for (let i = 0; i < 5; i++) {
    const start = performance.now();
    await page.goto('/agents', { waitUntil: 'domcontentloaded' });
    await expect(page.getByRole('heading', { name: 'Registered agents' })).toBeVisible();
    await expect(page.getByRole('row', { name: /Fixture agent 0/ })).toBeVisible();
    const ready = performance.now() - start;
    const dom = await page.evaluate(() => (performance.getEntriesByType('navigation')[0] as PerformanceNavigationTiming).domContentLoadedEventEnd);
    const metrics = new Map((await devtools.send('Performance.getMetrics')).metrics.map(metric => [metric.name, metric.value]));
    samples.push({ dom_content_loaded_ms: Math.round(dom), agent_table_visible_ms: Math.round(ready),
      js_heap_bytes: metrics.get('JSHeapUsedSize'), layout_ms: (metrics.get('LayoutDuration') ?? 0) * 1000 });
  }
  await devtools.detach();
  console.log('PHASE16_RENDER ' + JSON.stringify({ viewport: page.viewportSize(), samples }));
});
