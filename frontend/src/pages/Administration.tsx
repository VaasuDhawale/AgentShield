import { useDeferredValue, useRef, useState, type FormEvent } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { z } from 'zod';
import { permitted } from '../app/navigation';
import { useApi, useSession, useTenantRequest } from '../app/session';
import { useTheme, type Theme } from '../app/theme';
import { Badge, Confirm, DataTable, DateTime, Details, EmptyState, ErrorState, Loading, Modal, PageHeader, Pagination, Panel, SearchInput, Select, textLabel } from '../components/ui';
import { events, id, incident, incidentEntry, incidentPriority, incidentSeverity, incidentStatus, incidentTimeline, liveHealth, member, paginated, role, status, system, workspaceDetails } from '../services/contracts';
import { useReportDownload } from '../hooks/useReportDownload';
import { errorText } from '../services/http';

export function Health() {
  const readiness = useApi('/health/ready', status, { interval: 30_000, acceptStatus: 503 });
  const live = useApi('/health/live', liveHealth, { interval: 30_000 });
  const info = useApi('/v1/system/status', system, { interval: 30_000 });
  return <div className="stack"><PageHeader title="System health" description="Gateway liveness, readiness, and dependency status." actions={<button className="button" onClick={() => { void readiness.refetch(); void live.refetch(); void info.refetch(); }}>Refresh probes</button>} />
    <div className="split equal"><Panel title="Gateway process"><Details fields={[
      ['Liveness', <Badge value={live.data?.status === 'ok' ? 'UP' : live.isError ? 'DISCONNECTED' : null} dot />], ['Readiness', <Badge value={readiness.data?.status} dot />],
      ['Environment', info.data?.environment ?? null], ['Version', info.data?.version ?? null],
      ['Last probe', readiness.dataUpdatedAt ? <DateTime value={new Date(readiness.dataUpdatedAt).toISOString()} /> : null],
    ]} /></Panel>
    <Panel title="Dependency probes" flush>{readiness.isPending ? <Loading /> : readiness.isError ? <ErrorState error={readiness.error} /> : <DataTable label="Dependency probes" rows={Object.entries(readiness.data.dependencies)} rowKey={row => row[0]} columns={[
      { title: 'Dependency', render: row => row[0] }, { title: 'Status', render: row => <Badge value={row[1].status} dot /> },
      { title: 'Latency', render: row => row[1].latency_ms == null ? '—' : `${row[1].latency_ms.toFixed(1)} ms` },
    ]} />}</Panel></div>
    <Panel title="Telemetry services"><EmptyState title="Collector health is unavailable" detail="The gateway readiness contract covers required backends. Collector and scraper health are available through operator monitoring." /></Panel>
  </div>;
}

export function Incidents() {
  const { user } = useSession();
  const [params, setParams] = useSearchParams();
  const source = id.safeParse(params.get('from'));
  const canWrite = permitted(user, 'incidents:write');
  const [selected, setSelected] = useState(() => {
    const initial = id.safeParse(params.get('id'));
    return initial.success ? initial.data : '';
  });
  const [creating, setCreating] = useState(source.success);
  const [page, setPage] = useState(1);
  const [filter, setFilter] = useState('');
  const [severityFilter, setSeverityFilter] = useState('');
  const [priorityFilter, setPriorityFilter] = useState('');
  const parsedStatus = incidentStatus.safeParse(filter);
  const parsedSeverity = incidentSeverity.safeParse(severityFilter);
  const parsedPriority = incidentPriority.safeParse(priorityFilter);
  const list = useApi('/api/v1/incidents', paginated(incident), { query: { page,
    status: parsedStatus.success ? parsedStatus.data : undefined, severity: parsedSeverity.success ? parsedSeverity.data : undefined,
    priority: parsedPriority.success ? parsedPriority.data : undefined } });
  const detail = useApi('/api/v1/incidents/{incident_id}', incident, { params: { incident_id: selected }, enabled: Boolean(selected) });
  function closeEditor() { setCreating(false); if (source.success) setParams({}, { replace: true }); }
  return <div className="stack"><PageHeader title="Incident management" description="Investigate cases, review evidence, and coordinate response." actions={canWrite ?
    <button className="button primary" onClick={() => setCreating(true)}>Create incident</button> : undefined} />
    <Panel title="Incident queue" flush><div className="toolbar"><Select label="Status" options={[{ value: '', label: 'All' }, ...incidentStatus.options]} value={filter} onChange={event => { setFilter(event.target.value); setPage(1); }} />
      <Select label="Severity" options={[{ value: '', label: 'All' }, ...incidentSeverity.options]} value={severityFilter} onChange={event => { setSeverityFilter(event.target.value); setPage(1); }} />
      <Select label="Priority" options={[{ value: '', label: 'All' }, ...incidentPriority.options]} value={priorityFilter} onChange={event => { setPriorityFilter(event.target.value); setPage(1); }} /></div>
      {list.isPending ? <Loading /> : list.isError ? <ErrorState error={list.error} retry={() => void list.refetch()} /> : <>
        <DataTable label="Workspace incidents" rows={list.data.items} rowKey={row => row.id} columns={[
          { title: 'Incident', render: row => <button className="table-link" onClick={() => setSelected(row.id)}>{row.title}</button> }, { title: 'Severity', render: row => <Badge value={row.severity} /> },
          { title: 'Priority', render: row => row.priority },
          { title: 'Status', render: row => <Badge value={row.status} /> }, { title: 'Assigned to', render: row => <code>{row.assigned_user_id?.slice(0, 12) ?? 'Unassigned'}</code> },
          { title: 'Updated', render: row => <DateTime value={row.updated_at} /> },
        ]} /><Pagination page={page} count={list.data.total} previous={page > 1 ? () => setPage(page - 1) : undefined} next={page < 500 && page * list.data.page_size < list.data.total ? () => setPage(page + 1) : undefined} />
      </>}</Panel>
    {canWrite && creating && <CreateIncident sourceEvent={source.success ? source.data : undefined} close={closeEditor}
      saved={value => { closeEditor(); setSelected(value); }} />}
    {selected && (detail.data ? <IncidentDetail key={detail.data.id} item={detail.data} close={() => setSelected('')} /> :
      <Modal title="Incident details" description="Information stored by the gateway." open onOpenChange={() => setSelected('')}>{detail.isError ? <ErrorState error={detail.error} /> : <Loading />}</Modal>)}
  </div>;
}

type Incident = z.infer<typeof incident>;

function CreateIncident({ close, saved, sourceEvent }: { close: () => void; saved: (id: string) => void; sourceEvent?: string }) {
  const request = useTenantRequest();
  const titleInput = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const fields = new FormData(event.currentTarget);
    const title = String(fields.get('title') ?? '').trim();
    const description = String(fields.get('description') ?? '').trim();
    const severity = incidentSeverity.safeParse(fields.get('severity'));
    const priority = incidentPriority.safeParse(fields.get('priority'));
    const trigger = String(fields.get('trigger') ?? '').trim();
    const parsedTrigger = id.safeParse(trigger);
    if (!title || !severity.success || !priority.success || (trigger && !parsedTrigger.success)) { setError('Check the title, severity, priority, and event ID.'); return; }
    setBusy(true); setError('');
    try { const result = await request('post', '/api/v1/incidents', incident, { body: {
      title, description, severity: severity.data, priority: priority.data, trigger_event_id: parsedTrigger.success ? parsedTrigger.data : undefined,
    } }); saved(result.id); }
    catch (failure) { setError(errorText(failure)); } finally { setBusy(false); }
  }
  return <Modal title="Create incident" description="Add a case to the active workspace incident queue." open initialFocus={titleInput} onOpenChange={() => { if (!busy) close(); }}>
    <form className="stack" onSubmit={event => void submit(event)}><label className="field">Title<input ref={titleInput} className="input" name="title" required maxLength={200} /></label>
      <label className="field">Description<textarea className="area" name="description" maxLength={2000} /></label>
      <Select label="Severity" name="severity" defaultValue="MEDIUM" options={incidentSeverity.options} />
      <Select label="Priority" name="priority" defaultValue="P2" options={incidentPriority.options} />
      <label className="field">Confirmed policy violation event ID (optional)<input className="input mono" name="trigger" defaultValue={sourceEvent} maxLength={36} /></label>
      {error && <p className="notice" role="alert">{error}</p>}<button className="button primary" disabled={busy}>Create incident</button></form>
  </Modal>;
}

const transitions: Record<Incident['status'], Incident['status'][]> = {
  OPEN: ['INVESTIGATING'], INVESTIGATING: ['MITIGATED', 'RESOLVED'],
  MITIGATED: ['INVESTIGATING', 'RESOLVED'], RESOLVED: ['INVESTIGATING'],
};

function IncidentDetail({ item, close }: { item: Incident; close: () => void }) {
  const { user } = useSession();
  const request = useTenantRequest();
  const canWrite = permitted(user, 'incidents:write');
  const canAssign = canWrite && permitted(user, 'members:read');
  const canAudit = permitted(user, 'audit:read');
  const canSuspend = canWrite && permitted(user, 'agents:write') && item.status !== 'RESOLVED';
  const canExport = canAudit && permitted(user, 'audit:export');
  const params = { incident_id: item.id };
  const report = useReportDownload();
  const members = useApi('/v1/tenants/current/members', member.array(), { enabled: canAssign });
  const [page, setPage] = useState(1);
  const timeline = useApi('/api/v1/incidents/{incident_id}/timeline', incidentTimeline, { params, query: { page } });
  const legacyTimeline = useApi('/api/v1/events', events, { enabled: canAudit,
    query: { resource_id: item.id, newest: true, limit: 20 } });
  const [state, setState] = useState(item.status);
  const [assignee, setAssignee] = useState(item.assigned_user_id ?? '');
  const [owner, setOwner] = useState(item.owner_user_id ?? '');
  const [priority, setPriority] = useState(item.priority);
  const [level, setLevel] = useState(item.severity);
  const [resolution, setResolution] = useState(item.resolution ?? '');
  const [suspend, setSuspend] = useState('');
  const [busy, setBusy] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const [message, setMessage] = useState('');
  const eligible = (members.data ?? []).filter(row => row.status === 'ACTIVE');
  const choices = (current: string, fallback: string) => [{ value: '', label: 'Unassigned' },
    ...eligible.map(row => ({ value: row.user_id, label: row.full_name })),
    ...[...new Set([current, fallback])].filter(value => value && !eligible.some(row => row.user_id === value))
      .map(value => ({ value, label: value }))];
  const changes = state !== item.status || (assignee || null) !== item.assigned_user_id || (owner || null) !== item.owner_user_id
    || priority !== item.priority || level !== item.severity || (state === 'RESOLVED' && resolution.trim() !== (item.resolution ?? ''));
  async function append(event: FormEvent<HTMLFormElement>, kind: 'note' | 'evidence') {
    event.preventDefault();
    const form = event.currentTarget;
    const text = String(new FormData(form).get('entry') ?? '').trim();
    const eventId = id.safeParse(text);
    if (!text || (kind === 'evidence' && !eventId.success)) { setMessage('Enter a note or a valid audit event ID.'); return; }
    setBusy(true); setMessage('');
    try {
      if (kind === 'note') await request('post', '/api/v1/incidents/{incident_id}/notes', incidentEntry, { params, body: { note: text } });
      else await request('post', '/api/v1/incidents/{incident_id}/evidence', incidentEntry, { params, body: { event_id: text } });
      form.reset();
      setPage(1);
      setMessage(kind === 'note' ? 'Note saved.' : 'Audit evidence linked.');
    } catch (failure) { setMessage(errorText(failure)); } finally { setBusy(false); }
  }
  return <><Modal title={item.title} description="Recorded case details and audit history." drawer open onOpenChange={close}>
    <Details fields={[
      ['Incident ID', <code>{item.id}</code>], ['Severity', <Badge value={item.severity} />], ['Status', <Badge value={item.status} />],
      ['Priority', item.priority], ['Owner', eligible.find(row => row.user_id === item.owner_user_id)?.full_name ?? item.owner_user_id ?? 'Unassigned'],
      ['Assigned to', eligible.find(row => row.user_id === item.assigned_user_id)?.full_name ?? item.assigned_user_id ?? 'Unassigned'],
      ['Created', <DateTime value={item.created_at} />], ['Updated', <DateTime value={item.updated_at} />], ['Description', item.description || null],
      ['Resolved', item.resolved_at && <DateTime value={item.resolved_at} />], ['Resolution', item.resolution],
      ['Trigger event', item.trigger_event_id && (canAudit ? <Link to={`/audit?event=${item.trigger_event_id}`}>{item.trigger_event_id}</Link> : item.trigger_event_id)],
    ]} />
    {canWrite && <div className="stack">
      <Select label="Incident status" value={state} options={[item.status, ...transitions[item.status]]} onChange={event => setState(incidentStatus.parse(event.target.value))} />
      <Select label="Severity" value={level} options={incidentSeverity.options} onChange={event => setLevel(incidentSeverity.parse(event.target.value))} />
      <Select label="Priority" value={priority} options={incidentPriority.options} onChange={event => setPriority(incidentPriority.parse(event.target.value))} />
      {canAssign && <><Select label="Assignee" value={assignee} disabled={!members.data} options={choices(assignee, item.assigned_user_id ?? '')}
        onChange={event => setAssignee(event.target.value)} />
      <Select label="Owner" value={owner} disabled={!members.data} options={choices(owner, item.owner_user_id ?? '')}
        onChange={event => setOwner(event.target.value)} />
      {!members.data && <p className="small muted">{members.isError ? 'Member lookup failed.' : 'Loading active members.'}</p>}</>}
      {state === 'RESOLVED' && <label className="field">Resolution details<textarea className="area" value={resolution} maxLength={2000} onChange={event => setResolution(event.target.value)} /></label>}
      <button className="button primary" disabled={!changes || (state === 'RESOLVED' && !resolution.trim())} onClick={() => setConfirm(true)}>Save case changes</button>
      {state === 'RESOLVED' && !resolution.trim() && <p className="small muted">Enter resolution details to save.</p>}
      <form className="stack" onSubmit={event => void append(event, 'note')}>
        <label className="field">Analyst note<textarea className="area" name="entry" required maxLength={3000} /></label>
        <button className="button" disabled={busy}>Add note</button>
      </form>
      {canAudit && <form className="row" onSubmit={event => void append(event, 'evidence')}>
        <label className="field">Audit event ID<input className="input mono" name="entry" required maxLength={36} /></label>
        <button className="button" disabled={busy}>Link evidence</button>
      </form>}
      {canSuspend && <form className="row" onSubmit={event => {
        event.preventDefault();
        const candidate = id.safeParse(new FormData(event.currentTarget).get('agent'));
        if (candidate.success) setSuspend(candidate.data); else setMessage('Enter a valid linked agent ID.');
      }}>
        <label className="field">Linked agent ID<input className="input mono" name="agent" required maxLength={36} /></label>
        <button className="button danger">Emergency suspend</button>
      </form>}
    </div>}
    {message && <p className="notice" role="status">{message}</p>}
    <Panel title="Investigation timeline" actions={canExport && <div className="row">{(['csv', 'json'] as const).map(format =>
      <button key={format} className="button" disabled={report.downloading} onClick={() => void report.download(
        '/api/v1/incidents/{incident_id}/export', { params, query: { format } }, 'incident-evidence', format,
      )}>Export {format.toUpperCase()}</button>)}</div>}>
      {canExport && <p className="small muted">Exports include up to 100 timeline entries and linked event identifiers and hashes. Free-text notes stay in the case.</p>}
      {report.error && <p className="notice" role="alert">{report.error}</p>}
      {timeline.isError ? <ErrorState error={timeline.error} retry={() => void timeline.refetch()} /> : timeline.isPending ? <Loading /> : <>
        <DataTable label="Investigation timeline" rows={timeline.data.items} rowKey={row => row.id} columns={[
          { title: 'Time', render: row => <DateTime value={row.created_at} /> },
          { title: 'Entry', render: row => textLabel(row.kind) },
          { title: 'Actor', render: row => eligible.find(person => person.user_id === row.actor_id)?.full_name ?? row.actor_id.slice(0, 12) },
          { title: 'Details', render: row => <div>{row.note && <p>{row.note}</p>}{Object.entries(row.details).map(([key, value]) =>
            <div key={key}>{textLabel(key)} {value ?? 'cleared'}</div>)}</div> },
          { title: 'Evidence', render: row => row.evidence_id ? canAudit ?
            <Link to={`/audit?event=${row.evidence_id}`}>Open event</Link> : row.evidence_id : '—' },
        ]} />
        <Pagination page={page} previous={page > 1 ? () => setPage(page - 1) : undefined}
          next={timeline.data.has_more && page < 100 ? () => setPage(page + 1) : undefined} />
      </>}
    </Panel>
    {legacyTimeline.data && legacyTimeline.data.items.length > 0 && <Panel title="Case audit history">
      <DataTable label="Incident audit history" rows={legacyTimeline.data.items} rowKey={row => row.event_id} columns={[
        { title: 'Change', render: row => <Link to={'/audit?trace=' + row.trace_id}>{textLabel(row.event_type)}</Link> }, { title: 'Time', render: row => <DateTime value={row.timestamp} /> },
      ]} /></Panel>}
  </Modal>{confirm && <Confirm title="Update incident" detail="Save the selected case state and assignment." action="Save changes" close={() => setConfirm(false)} onConfirm={async () => {
    const updated = await request('patch', '/api/v1/incidents/{incident_id}', incident, { params, body: {
      status: state, priority, severity: level,
      ...(state === 'RESOLVED' ? { resolution: resolution.trim() } : {}),
      ...(canAssign && (assignee || null) !== item.assigned_user_id ? { assigned_user_id: assignee || null } : {}),
      ...(canAssign && (owner || null) !== item.owner_user_id ? { owner_user_id: owner || null } : {}),
    } });
    setResolution(updated.resolution ?? '');
    setMessage('Case changes saved.');
  }} />}
    {suspend && <Confirm title="Emergency suspend agent" detail="The gateway will block subsequent governed operations for the linked agent."
      action="Suspend agent" danger close={() => setSuspend('')} onConfirm={async () => {
        await request('post', '/api/v1/incidents/{incident_id}/suspend-agent', incidentEntry, { params, body: { agent_id: suspend, confirm: true } });
        setPage(1); setMessage('Agent suspended.');
      }} />}
  </>;
}

export function Users() {
  const { user } = useSession();
  const request = useTenantRequest();
  const [search, setSearch] = useState('');
  const [selected, setSelected] = useState<string>();
  const [manage, setManage] = useState<'add' | z.infer<typeof member>>();
  const [remove, setRemove] = useState<z.infer<typeof member>>();
  const term = useDeferredValue(search.toLowerCase().trim());
  const members = useApi('/v1/tenants/current/members', member.array(), {});
  const canReadRoles = permitted(user, 'roles:read');
  const canManage = permitted(user, 'members:write') && canReadRoles;
  const roles = useApi('/v1/roles', role.array(), { enabled: canReadRoles });
  const detail = roles.data?.find(row => row.id === selected);
  const assignable = roles.data?.filter(row => row.name !== 'Restricted Platform Admin') ?? [];
  return <div className="stack"><PageHeader title="Users & roles" description="Review memberships and effective workspace permission definitions." actions={canManage ?
    <div className="row"><button className="button primary" disabled={!assignable.length} onClick={() => setManage('add')}>Add member</button>
      {!assignable.length && <span className="small muted">Assignable roles must load first.</span>}</div> : undefined} />
    <Panel title="Workspace members" flush><div className="toolbar"><SearchInput label="Search workspace members" value={search} onChange={setSearch} /></div>
      {members.isPending ? <Loading /> : members.isError ? <ErrorState error={members.error} retry={() => void members.refetch()} /> : <DataTable label="Workspace members" rows={members.data.filter(row => `${row.full_name} ${row.email} ${row.role_name ?? ''}`.toLowerCase().includes(term))} rowKey={row => row.user_id} columns={[
        { title: 'Name', render: row => row.full_name }, { title: 'Email', render: row => row.email }, { title: 'Role', render: row => row.role_name ?? 'Unassigned' },
        { title: 'Status', render: row => <Badge value={row.status} /> }, { title: 'Joined', render: row => <DateTime value={row.joined_at} /> },
        ...(canManage ? [{ title: 'Actions', render: (row: z.infer<typeof member>) => row.user_id === user.id ? <span className="small muted">Current account</span> :
          <div className="row"><button className="button" disabled={!assignable.length} onClick={() => setManage(row)}>Change role</button>
            <button className="button danger" onClick={() => setRemove(row)}>Remove</button></div> }] : []),
      ]} />}</Panel>
    <Panel title="Role definitions" flush>{!canReadRoles ? <EmptyState title="Role access required" detail="The workspace role does not have permission to list role definitions." /> : roles.isPending ? <Loading /> : roles.isError ? <ErrorState error={roles.error} /> : <DataTable label="Role definitions" rows={roles.data} rowKey={row => row.id} columns={[
      { title: 'Role', render: row => <button className="table-link" onClick={() => setSelected(row.id)}>{row.name}</button> }, { title: 'Permissions', render: row => row.permissions.length },
    ]} />}</Panel>
    {detail && <Modal title={detail.name} description={detail.description || 'Permission definitions for this role.'} open onOpenChange={() => setSelected(undefined)} drawer>
      <ul>{detail.permissions.map(value => <li key={value}><code>{value}</code></li>)}</ul></Modal>}
    {manage && <MemberEditor current={manage === 'add' ? undefined : manage} choices={assignable} close={() => setManage(undefined)} />}
    {remove && <Confirm title="Remove workspace member" detail={`Remove workspace access for ${remove.full_name || remove.email}.`} action="Remove member" danger close={() => setRemove(undefined)}
      onConfirm={async () => { await request('delete', '/v1/tenants/current/members/{user_id}', z.undefined(), { params: { user_id: remove.user_id } }); }} />}
  </div>;
}

function MemberEditor({ current, choices, close }: { current?: z.infer<typeof member>; choices: z.infer<typeof role>[]; close: () => void }) {
  const request = useTenantRequest();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const values = new FormData(event.currentTarget);
    const roleId = id.safeParse(values.get('role'));
    if (!roleId.success || !choices.some(choice => choice.id === roleId.data)) { setError('Choose an assignable workspace role.'); return; }
    setBusy(true); setError('');
    try {
      if (current) await request('patch', '/v1/tenants/current/members/{user_id}', member,
        { params: { user_id: current.user_id }, body: { role_id: roleId.data } });
      else await request('post', '/v1/tenants/current/members', member, { body: {
        role_id: roleId.data, full_name: String(values.get('name') ?? '').trim(), email: String(values.get('email') ?? '').trim(),
      } });
      close();
    } catch (failure) { setError(errorText(failure)); } finally { setBusy(false); }
  }
  return <Modal title={current ? 'Change workspace role' : 'Add workspace member'} description={current ? current.full_name : 'Assign a role to a member identified by their verified sign-in email.'}
    open onOpenChange={() => { if (!busy) close(); }}><form className="stack" onSubmit={event => void submit(event)}>
      {!current && <><label className="field">Full name<input className="input" name="name" required maxLength={150} /></label>
        <label className="field">Email<input className="input" type="email" name="email" required maxLength={255} /></label></>}
      <Select label="Workspace role" name="role" options={choices.map(choice => ({ value: choice.id, label: choice.name }))} defaultValue={current?.role_id ?? undefined} />
      {error && <p className="notice" role="alert">{error}</p>}<button className="button primary" disabled={busy}>{current ? 'Save role' : 'Add member'}</button>
    </form></Modal>;
}

export function Settings() {
  const { user, logout, switchTenant } = useSession();
  const { theme, setTheme } = useTheme();
  const [confirm, setConfirm] = useState(false);
  const workspace = useApi('/v1/tenants/current', workspaceDetails, {});
  return <div className="stack"><PageHeader title="Settings" description="Manage appearance and the current workspace session." />
    <div className="split equal"><Panel title="Appearance"><Select label="Theme" options={['dark', 'light', 'system']} value={theme} onChange={event => setTheme(event.target.value as Theme)} /></Panel>
    <Panel title="Workspace"><div className="stack"><Select label="Active workspace" value={user.active_tenant_id} options={user.available_tenants.map(row => ({ value: row.id, label: row.name }))}
      onChange={event => void switchTenant(event.target.value)} /><Details fields={[
      ['Workspace ID', <code>{user.active_tenant_id}</code>], ['Active role', user.active_role], ['Granted permissions', user.permissions.length],
      ['Workspace status', workspace.data?.status], ['Tier', workspace.data?.tier], ['Registered', workspace.data && <DateTime value={workspace.data.created_at} />],
    ]} /></div></Panel></div>
    <Panel title="Account and session"><div className="stack"><Details fields={[
      ['Name', user.full_name], ['Email', user.email], ['Authentication', 'Organization single sign-on'],
    ]} /><div><button className="button danger" onClick={() => setConfirm(true)}>Sign out</button></div></div></Panel>
    {confirm && <Confirm title="Sign out of AgentShield" detail="End this console session and remove workspace data from the current browser view." action="Sign out" danger close={() => setConfirm(false)} onConfirm={logout} />}
  </div>;
}
