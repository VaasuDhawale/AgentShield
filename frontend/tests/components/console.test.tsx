import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { useState } from 'react';
import { afterEach, expect, test, vi } from 'vitest';
import { permitted, routeItem } from '../../src/app/navigation';
import { Confirm, DataTable, SearchInput } from '../../src/components/ui';
import type { Profile } from '../../src/services/contracts';
import { ApiError } from '../../src/services/http';

afterEach(cleanup);

test('search filter updates the accessible table and clears an empty result', () => {
  const FIXTURE_ROWS = ['Alpha fixture', 'Beta fixture'];
  function FixtureFilter() {
    const [search, setSearch] = useState('');
    return <>
      <SearchInput label="Filter agents" value={search} onChange={setSearch} />
      <DataTable label="Agents" rows={FIXTURE_ROWS.filter(row => row.toLowerCase().includes(search.toLowerCase()))}
        rowKey={row => row} columns={[{ title: 'Agent', render: row => row }]} empty="No matching agents" />
    </>;
  }

  render(<FixtureFilter />);
  const filter = screen.getByRole('searchbox', { name: 'Filter agents' });
  expect(within(screen.getByRole('table', { name: 'Agents' })).getAllByRole('row')).toHaveLength(3);
  fireEvent.change(filter, { target: { value: 'BETA' } });
  expect(screen.getByRole('cell', { name: 'Beta fixture' })).toBeTruthy();
  expect(screen.queryByRole('cell', { name: 'Alpha fixture' })).toBeNull();
  fireEvent.change(filter, { target: { value: 'missing' } });
  expect(screen.getByText('No matching agents')).toBeTruthy();
  fireEvent.change(filter, { target: { value: '' } });
  expect(within(screen.getByRole('table', { name: 'Agents' })).getAllByRole('row')).toHaveLength(3);
});

test('confirmation waits for one gateway operation and closes after success', async () => {
  const close = vi.fn();
  let finish: () => void = () => { throw new Error('Missing fixture operation'); };
  const act = vi.fn(() => new Promise<void>(resolve => { finish = resolve; }));
  render(<Confirm title="Review action" detail="Approve a fixture change." action="Approve" close={close} onConfirm={act} />);
  const dialog = screen.getByRole('dialog', { name: 'Review action' });
  fireEvent.click(within(dialog).getByRole('button', { name: 'Approve' }));
  const pending = within(dialog).getByRole<HTMLButtonElement>('button', { name: 'Waiting for gateway…' });
  expect(pending.disabled).toBe(true);
  fireEvent.click(pending);
  expect(act).toHaveBeenCalledTimes(1);
  expect(close).not.toHaveBeenCalled();
  finish();
  await waitFor(() => expect(close).toHaveBeenCalledTimes(1));
});

test('confirmation renders a safe gateway denial and permits cancellation', async () => {
  const close = vi.fn();
  const reject = vi.fn(async () => { throw new ApiError(403); });
  render(<Confirm title="Publish policy" detail="Publish the fixture policy." action="Publish" close={close} onConfirm={reject} />);
  fireEvent.click(screen.getByRole('button', { name: 'Publish' }));
  expect((await screen.findByRole('alert')).textContent).toBe('The gateway denied access.');
  expect(close).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
  expect(close).toHaveBeenCalledTimes(1);
});

test('deep navigation matches route permissions for the current workspace', () => {
  const FIXTURE_VIEWER: Profile = { id: 'fixture-user', email: 'viewer@example.invalid', full_name: 'Fixture viewer',
    active_role: 'Viewer', is_superuser: false, active_tenant_id: 'fixture-tenant', active_tenant_name: 'Fixture workspace',
    available_tenants: [], permissions: ['agents:read'] };
  for (const [path, allowed] of [['/agents/fixture', true], ['/users', false], ['/audit', false]] as const) {
    const item = routeItem(path);
    if (!('permission' in item)) throw new Error(`Fixture route ${path} is missing its permission`);
    expect(item.permission).toBeDefined();
    expect(permitted(FIXTURE_VIEWER, item.permission)).toBe(allowed);
  }
});
