import * as Tabs from '@radix-ui/react-tabs';
import { Bot, Maximize, Minus, Plus } from 'lucide-react';
import { lazy, Suspense, useCallback, useDeferredValue, useMemo, useRef, useState, type FormEvent } from 'react';
import { Link, useLocation, useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { z } from 'zod';
import { permitted } from '../app/navigation';
import { useApi, useSession, useTenantRequest } from '../app/session';
import type { ChartTheme } from '../components/Chart';
import { Badge, Confirm, DataTable, DateTime, Details, EmptyState, ErrorState, Loading, Modal, PageHeader, Pagination, Panel, SearchInput, Select } from '../components/ui';
import { agent, capability as capabilitySummary, credentials, events, execution, id, modelProfile, newCredential, rotation, run, severity, type Agent } from '../services/contracts';
import { errorText, type ApiBody } from '../services/http';

const Chart = lazy(() => import('../components/Chart'));
const agentScopes = ['prompts:intercept', 'tools:read', 'tools:execute', 'executions:log', 'mcp:proxy', 'llm:generate', 'agents:delegate'] as const;
const form = z.object({ slug: z.string().regex(/^[a-z][a-z0-9_-]{1,79}$/), name: z.string().trim().min(1).max(100), scopes: z.enum(agentScopes).array().min(1) });
const detailTabs = ['Overview', 'Executions', 'Threats', 'Permissions', 'Tools', 'Policies', 'Activity', 'Settings'];
const all = { value: '', label: 'Select agent' };
const compactId = (value: string) => value.slice(0, 12);

function CredentialOnce({ value, close }: { value: string; close: () => void }) {
  return <Modal open title="New agent credential" description="Store this newly issued credential in your secret manager before closing." onOpenChange={close}>
    <pre aria-label="One-time agent credential">{value}</pre><button className="button primary" onClick={close}>Close credential</button>
  </Modal>;
}

function Register({ close, updated }: { close: () => void; updated: () => void }) {
  const request = useTenantRequest();
  const [scopes, setScopes] = useState<string[]>([]);
  const [secret, setSecret] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const values = new FormData(event.currentTarget);
    const data = form.safeParse({ name: values.get('name'), slug: values.get('slug'), scopes });
    if (!data.success) { setError('Enter a name, use a valid slug, and select at least one required scope.'); return; }
    setBusy(true); setError('');
    try {
      const result = await request('post', '/api/v1/agents', newCredential, { body: data.data });
      setSecret(result.api_key); updated();
    } catch (failure) { setError(errorText(failure)); } finally { setBusy(false); }
  }
  if (secret) return <CredentialOnce value={secret} close={() => { setSecret(''); close(); }} />;
  return <Modal title="Register an agent" description="Choose the minimum scopes the agent needs. Registration issues a new credential." open onOpenChange={() => { if (!busy) close(); }}>
    <form className="stack" onSubmit={event => void submit(event)}><label className="field">Name<input className="input" name="name" required maxLength={100} /></label>
      <label className="field">Slug<input className="input mono" name="slug" required pattern="[a-z][a-z0-9_\-]{1,79}" maxLength={80} /></label>
      <fieldset><legend>Credential scopes</legend>{agentScopes.map(scope => <label className="row small" key={scope}><input type="checkbox" checked={scopes.includes(scope)} onChange={event => setScopes(values => event.target.checked ? [...values, scope] : values.filter(value => value !== scope))} /><code>{scope}</code></label>)}</fieldset>
      {error && <p className="notice" role="alert">{error}</p>}<button className="button primary" disabled={busy}>{busy ? 'Registering…' : 'Register agent'}</button></form>
  </Modal>;
}

export function Agents() {
  const { user } = useSession();
  const { '*': selected } = useParams();
  const [params] = useSearchParams();
  const initialPage = Number(params.get('page') ?? 1);
  const [page, setPage] = useState(Number.isSafeInteger(initialPage) && initialPage > 0 ? initialPage : 1);
  const [search, setSearch] = useState('');
  const [registering, setRegistering] = useState(false);
  const query = useDeferredValue(search.trim().toLowerCase());
  const list = useApi('/api/v1/agents', agent.array(), { query: { page }, enabled: !selected });
  const detail = useApi('/api/v1/agents/{agent_id}', agent, { params: { agent_id: selected ?? '' }, enabled: Boolean(selected) && id.safeParse(selected).success });
  const current = detail.data;
  const canRegister = permitted(user, 'agents:write') && permitted(user, 'credentials:manage');
  return <div className="stack"><PageHeader title={current?.name ?? 'AI agents'} description={selected ? 'Registered identity, traffic, and permissions.' : 'Manage AI runtime identities within this workspace.'} actions={selected ?
    <Link className="button" to="/agents">Back to agents</Link> : canRegister ? <button className="button primary" onClick={() => setRegistering(true)}><Plus size={17} />Register agent</button> : undefined} />
    {selected ? current ? <AgentDetail key={current.id} item={current} updated={() => void detail.refetch()} /> : !id.safeParse(selected).success ?
      <Panel title="Agent unavailable"><EmptyState title="Invalid agent identifier" detail="Choose a registered agent from the registry." /></Panel> : detail.isError ?
      <ErrorState error={detail.error} retry={() => void detail.refetch()} /> : <Loading /> :
      list.isError ? <ErrorState error={list.error} retry={() => void list.refetch()} /> : list.isPending ? <Loading /> :
      <Panel title="Registered agents" flush><div className="toolbar"><SearchInput label="Search agents on this page" value={search} onChange={setSearch} /></div>
        <DataTable label="AI agents" rows={list.data.filter(item => `${item.name} ${item.slug} ${item.id}`.toLowerCase().includes(query))} rowKey={row => row.id} columns={[
          { title: 'Agent', render: row => <Link className="row" to={`/agents/${row.id}?page=${page}`}><Bot size={16} />{row.name}</Link> }, { title: 'Status', render: row => <Badge value={row.status} /> },
          { title: 'Risk profile', render: row => <Badge value={row.risk} /> }, { title: 'Model profile', render: row => <code>{row.model_profile_id ? compactId(row.model_profile_id) : 'Unassigned'}</code> },
          { title: 'Last heartbeat', render: row => <DateTime value={row.last_heartbeat_at} /> },
        ]} /><Pagination page={page} previous={page > 1 ? () => setPage(page - 1) : undefined} next={list.data.length === 50 ? () => setPage(page + 1) : undefined} /></Panel>}
    {registering && <Register close={() => setRegistering(false)} updated={() => void list.refetch()} />}
  </div>;
}

function AgentDetail({ item, updated }: { item: Agent; updated: () => void }) {
  const { user } = useSession();
  const [tab, setTab] = useState('Overview');
  return <div className="stack"><div className="row"><Badge value={item.status} /><Badge value={item.risk} /><code>{item.id}</code></div>
    <Tabs.Root value={tab} onValueChange={setTab}><Tabs.List className="tabs" aria-label="Agent detail tabs">{detailTabs.map(value => <Tabs.Trigger className="tab" key={value} value={value}>{value}</Tabs.Trigger>)}</Tabs.List>
      <Tabs.Content value="Overview" className="stack" style={{ paddingTop: '1rem' }}><Panel title="Agent identity"><Details fields={[
        ['Slug', item.slug], ['Model profile', item.model_profile_id ? <code>{item.model_profile_id}</code> : 'Unassigned'],
        ['Last heartbeat', <DateTime value={item.last_heartbeat_at} />], ['Request budget per minute', item.requests_per_minute ?? 'Unconfigured'], ['Token budget per minute', item.tokens_per_minute ?? 'Unconfigured'],
      ]} /></Panel></Tabs.Content>
      <Tabs.Content value="Executions" style={{ paddingTop: '1rem' }}><ExecutionList key={item.id} agentId={item.id} /></Tabs.Content>
      {['Activity', 'Threats'].map(value => <Tabs.Content key={value} value={value} style={{ paddingTop: '1rem' }}>{permitted(user, 'audit:read') ? <AgentEvents item={item} threats={value === 'Threats'} /> : <EmptyState title="Audit access required" detail="This tab uses records protected by the audit permission." />}</Tabs.Content>)}
      <Tabs.Content value="Permissions" style={{ paddingTop: '1rem' }}><AgentPermissions item={item} /></Tabs.Content>
      <Tabs.Content value="Tools" style={{ paddingTop: '1rem' }}><AgentCapabilities item={item} tools /></Tabs.Content>
      <Tabs.Content value="Policies" style={{ paddingTop: '1rem' }}><Panel title="Agent policy assignment"><EmptyState title="Effective policy list unavailable" detail="Agent audit records show individual policy versions used during enforcement." />{permitted(user, 'policies:read') && <Link className="button" to="/policies">Browse policies</Link>}</Panel></Tabs.Content>
      <Tabs.Content value="Settings" style={{ paddingTop: '1rem' }}><AgentSettings item={item} updated={updated} /></Tabs.Content>
    </Tabs.Root></div>;
}

function AgentEvents({ item, threats }: { item: Agent; threats: boolean }) {
  const [start] = useState(() => new Date(Date.now() - 86_400_000).toISOString());
  const [cursors, setCursors] = useState<string[]>([]);
  const result = useApi('/api/v1/events', events, { query: { limit: 100, start, after: cursors.at(-1), agent_id: item.id } });
  const rows = result.data?.items.filter(record => record.agent_id === item.id && (!threats || record.event_type.startsWith('SECURITY_DETECTION'))) ?? [];
  return <Panel title={threats ? 'Detected threats in retrieved events' : 'Agent activity in retrieved events'} flush>
    {result.isPending ? <Loading /> : result.isError ? <ErrorState error={result.error} /> : <><DataTable label="Agent activity" rows={rows} rowKey={row => row.event_id} empty="No agent events on this tenant event page for the last 24 hours." columns={[
      { title: 'Event', render: row => <Link to={`/audit?trace=${row.trace_id}`}>{row.event_type.replaceAll('_', ' ')}</Link> }, { title: 'Severity', render: row => <Badge value={row.severity} /> }, { title: 'Recorded', render: row => <DateTime value={row.timestamp} /> },
    ]} /><Pagination page={cursors.length + 1} previous={cursors.length ? () => setCursors(cursors.slice(0, -1)) : undefined}
      next={result.data.next_cursor ? () => setCursors([...cursors, result.data.next_cursor!]) : undefined} /></>}
  </Panel>;
}

function AgentPermissions({ item }: { item: Agent }) {
  const { user } = useSession();
  const request = useTenantRequest();
  const [rotate, setRotate] = useState<string>();
  const [secret, setSecret] = useState('');
  const [capability, setCapability] = useState('');
  const [change, setChange] = useState<boolean>();
  const [notice, setNotice] = useState('');
  const visible = permitted(user, 'credentials:manage');
  const result = useApi('/api/v1/agents/{agent_id}/credentials', credentials.array(), { params: { agent_id: item.id }, enabled: visible });
  return <div className="stack"><Panel title="Credential scopes" flush>
    {!visible ? <EmptyState title="Credential access required" detail="Credential metadata is restricted to credential managers." /> : result.isPending ? <Loading /> : result.isError ? <ErrorState error={result.error} /> :
      <DataTable label="Agent credentials" rows={result.data} rowKey={row => row.id} columns={[
        { title: 'Credential', render: row => row.name }, { title: 'Scopes', render: row => <code>{row.scopes.join(', ')}</code> },
        { title: 'Status', render: row => <Badge value={row.is_revoked ? 'REVOKED' : 'ACTIVE'} /> }, { title: 'Expires', render: row => <DateTime value={row.expires_at} /> },
        { title: 'Actions', render: row => !row.is_revoked && <button className="button" onClick={() => setRotate(row.id)}>Rotate</button> },
      ]} />}</Panel>
    <AgentCapabilities item={item} />
    <Panel title="Capability management"><div className="stack">
      {permitted(user, 'agents:write') && <><label className="field">Capability name<input className="input mono" value={capability} maxLength={60} onChange={event => setCapability(event.target.value)} /></label>
        <div className="row"><button className="button" disabled={!/^[A-Za-z0-9:_-]{1,60}$/.test(capability) || capability.startsWith('mcp:')} onClick={() => setChange(true)}>Enable</button>
          <button className="button danger" disabled={!/^[A-Za-z0-9:_-]{1,60}$/.test(capability) || capability.startsWith('mcp:')} onClick={() => setChange(false)}>Disable</button></div></>}
      {notice && <p className="notice" role="status">{notice}</p>}</div></Panel>
    {rotate && <Confirm title="Rotate agent credential" detail="The gateway revokes the selected credential and issues a replacement." action="Rotate credential" danger close={() => setRotate(undefined)}
      onConfirm={async () => { const response = await request('post', '/api/v1/agents/{agent_id}/credentials/{credential_id}/rotate', rotation, { params: { agent_id: item.id, credential_id: rotate } }); setSecret(response.new_credential.api_key); }} />}
    {!rotate && secret && <CredentialOnce value={secret} close={() => setSecret('')} />}
    {change !== undefined && <Confirm title="Change agent capability" detail={`${change ? 'Enable' : 'Disable'} ${capability} for ${item.name}.`} action={change ? 'Enable capability' : 'Disable capability'} danger={!change}
      close={() => setChange(undefined)} onConfirm={async () => { const result = await request('put', '/api/v1/agents/{agent_id}/capabilities/{name}', capabilitySummary,
        { params: { agent_id: item.id, name: capability }, body: { enabled: change } }); setNotice(`${result.capability} ${result.enabled ? 'enabled' : 'disabled'}.`); }} />}
  </div>;
}

function AgentCapabilities({ item, tools = false }: { item: Agent; tools?: boolean }) {
  const [page, setPage] = useState(1);
  const list = useApi('/api/v1/agents/{agent_id}/capabilities', capabilitySummary.array(), { params: { agent_id: item.id }, query: { page } });
  return <Panel title={tools ? 'MCP capability grants' : 'Recorded capabilities'} flush>{list.isPending ? <Loading /> : list.isError ? <ErrorState error={list.error} /> : <>
    <DataTable label="Agent capabilities" rows={list.data.filter(row => !tools || row.capability.startsWith('mcp:'))} rowKey={row => row.capability} columns={[
      { title: 'Capability', render: row => <code>{row.capability}</code> }, { title: 'Enabled', render: row => row.enabled ? 'Yes' : 'No' },
    ]} /><Pagination page={page} previous={page > 1 ? () => setPage(page - 1) : undefined} next={list.data.length === 100 ? () => setPage(page + 1) : undefined} />
  </>}</Panel>;
}

function AgentSettings({ item, updated }: { item: Agent; updated: () => void }) {
  const { user } = useSession();
  const request = useTenantRequest();
  const [change, setChange] = useState<ApiBody<'/api/v1/agents/{agent_id}', 'patch'>>();
  const [risk, setRisk] = useState(severity.exclude(['INFO']).parse(item.risk));
  const [model, setModel] = useState(item.model_profile_id ?? '');
  const profiles = useApi('/api/v1/llm/profiles', modelProfile.array(), {});
  const suspended = item.status === 'SUSPENDED';
  if (!permitted(user, 'agents:write')) return <EmptyState title="Agent configuration is read-only" detail="Your workspace role does not include agent write permission." />;
  return <Panel title="Runtime configuration"><div className="stack"><div className="row">
    <Select label="Risk profile" value={risk} onChange={event => setRisk(severity.exclude(['INFO']).parse(event.target.value))} options={severity.options.filter(value => value !== 'INFO')} />
    <button className="button" disabled={risk === item.risk} onClick={() => setChange({ risk })}>Update risk</button></div>
    <form className="row" onSubmit={event => { event.preventDefault(); if (!model || id.safeParse(model).success) setChange({ model_profile_id: model || null }); }}>
      <Select label="Model profile" value={model} options={[{ value: '', label: 'Unassigned' }, ...(profiles.data ?? []).map(profile =>
        ({ value: profile.id, label: profile.name })), ...(model && !profiles.data?.some(profile => profile.id === model) ? [{ value: model, label: model }] : [])]}
        onChange={event => setModel(event.target.value)} />
      <button className="button" disabled={(model || null) === item.model_profile_id || (model !== '' && !id.safeParse(model).success)}>Update assignment</button></form>
    <form className="row" onSubmit={event => {
      event.preventDefault();
      const values = Object.fromEntries(new FormData(event.currentTarget));
      const limits = z.object({ requests_per_minute: z.coerce.number().int().min(1).max(10_000), tokens_per_minute: z.coerce.number().int().min(1).max(10_000_000) }).safeParse(values);
      if (limits.success) setChange(limits.data);
    }}><label className="field">Requests per minute<input className="input" type="number" name="requests_per_minute" min={1} max={10000} defaultValue={item.requests_per_minute ?? ''} required /></label>
      <label className="field">Tokens per minute<input className="input" type="number" name="tokens_per_minute" min={1} max={10000000} defaultValue={item.tokens_per_minute ?? ''} required /></label>
      <button className="button">Update budgets</button></form>
    <div><button className={`button${suspended ? '' : ' danger'}`} onClick={() => setChange({ status: suspended ? 'ACTIVE' : 'SUSPENDED' })}>{suspended ? 'Reactivate agent' : 'Suspend agent'}</button></div>
    {change && <Confirm title="Confirm agent change" detail={`Apply the selected runtime configuration change to ${item.name}.`} action="Apply change" close={() => setChange(undefined)} danger={change.status === 'SUSPENDED'}
      onConfirm={async () => { await request('patch', '/api/v1/agents/{agent_id}', agent, { params: { agent_id: item.id }, body: change }); updated(); }} />}
  </div></Panel>;
}

function ExecutionList({ agentId }: { agentId: string }) {
  const [page, setPage] = useState(1);
  const rows = useApi('/api/v1/agents/{agent_id}/executions', execution.array(), { params: { agent_id: agentId }, query: { page } });
  const { user } = useSession();
  const [selected, setSelected] = useState<string>();
  const evidence = useApi('/api/v1/events', events, { enabled: Boolean(selected) && permitted(user, 'audit:read'), query: { execution_id: selected, limit: 100 } });
  const detail = rows.data?.find(row => row.id === selected);
  const traceRows = evidence.data?.items.filter(row => row.execution_id === selected) ?? [];
  return <Panel title="Recorded executions" flush>{rows.isPending ? <Loading /> : rows.isError ? <ErrorState error={rows.error} /> : <>
    <DataTable label="Agent executions" rows={rows.data} rowKey={row => row.id} columns={[
      { title: 'Execution ID', render: row => <button className="table-link mono" onClick={() => setSelected(row.id)}>{compactId(row.id)}</button> },
      { title: 'Run', render: row => <code>{row.run_id ? compactId(row.run_id) : '—'}</code> }, { title: 'Status', render: row => <Badge value={row.status} /> },
      { title: 'Decision', render: row => <Badge value={row.decision} /> }, { title: 'Created', render: row => <DateTime value={row.created_at} /> },
    ]} /><Pagination page={page} previous={page > 1 ? () => setPage(page - 1) : undefined} next={rows.data.length === 50 ? () => setPage(page + 1) : undefined} />
  </>}{detail && <Modal open onOpenChange={() => setSelected(undefined)} title="Execution details" description="Only timestamps and security stages recorded by the gateway are shown." drawer>
    <Details fields={[
      ['Execution', <code>{detail.id}</code>], ['Run', detail.run_id], ['Created', <DateTime value={detail.created_at} />],
      ['Status', <Badge value={detail.status} />], ['Decision', <Badge value={detail.decision} />],
    ]} />
    {traceRows.length ? <ul className="timeline">{traceRows.map(row => <li key={row.event_id}><span className="dot" /><div><Link to={`/audit?trace=${row.trace_id}`}>{row.event_type.replaceAll('_', ' ')}</Link><p><DateTime value={row.timestamp} /></p></div></li>)}</ul> :
      <EmptyState title="No linked stages in this view" detail="Stage lookup uses the first page of recent tenant events, subject to audit permissions." />}
  </Modal>}</Panel>;
}

export function Executions() {
  const [selected, setSelected] = useState('');
  const list = useApi('/api/v1/agents', agent.array(), {});
  return <div className="stack"><PageHeader title="Execution history" description="Select a registered agent to inspect its authorized execution history." />
    {list.isError ? <ErrorState error={list.error} /> : list.isPending ? <Loading /> : <><Select label="Agent" options={[all, ...list.data.map(item => ({ value: item.id, label: item.name }))]} value={selected} onChange={event => setSelected(event.target.value)} />
      {selected ? <ExecutionList key={selected} agentId={selected} /> : <Panel title="Agent executions"><EmptyState title="Select an agent" detail="The gateway exposes execution history by agent." /></Panel>}</>}
  </div>;
}

export function Topology() {
  const [find, setFind] = useState('');
  const [selected, setSelected] = useState('');
  const [zoom, setZoom] = useState(1);
  const [fit, setFit] = useState(0);
  const [error, setError] = useState('');
  const graph = useRef<HTMLDivElement>(null);
  const navigate = useNavigate();
  const list = useApi('/api/v1/agents', agent.array(), {});
  const agents = useMemo(() => (list.data ?? []).filter(item => item.name.toLowerCase().includes(find.toLowerCase())), [find, list.data]);
  const current = agents.find(item => item.id === selected);
  const related = useApi('/api/v1/agents/{agent_id}/runs', run.array(), { params: { agent_id: selected }, enabled: Boolean(current) });
  const location = useLocation();
  const relationships = useMemo(() => agents.flatMap(item => item.model_profile_id ? [{ id: item.id, name: item.name, profile: item.model_profile_id }] : []), [agents]);
  const chart = useCallback(({ colors, text }: ChartTheme) => {
    const profiles = [...new Set(relationships.map(item => item.profile))];
    return { series: [{ type: 'graph', layout: 'circular', roam: true, zoom, legendHoverLink: true,
      emphasis: { focus: 'adjacency' }, label: { show: true, color: text },
      data: [...agents.map(item => ({ id: item.id, name: `${item.name} · ${compactId(item.id)}`, symbolSize: item.id === selected ? 38 : 25,
        itemStyle: { color: item.risk === 'CRITICAL' ? colors[4] : item.risk === 'HIGH' ? colors[3] : colors[0] } })),
      ...profiles.map(value => ({ id: value, name: `Model · ${compactId(value)}`, symbol: 'diamond', symbolSize: 26, itemStyle: { color: colors[1] } }))],
      links: relationships.map(item => ({ source: item.id, target: item.profile, lineStyle: { opacity: !selected || selected === item.id ? .85 : .25 } })) }] };
  }, [agents, relationships, selected, zoom]);
  async function toggleFullscreen() {
    try { if (document.fullscreenElement) await document.exitFullscreen(); else await graph.current?.requestFullscreen(); }
    catch { setError('Fullscreen is unavailable in this browser.'); }
  }
  return <div className="stack"><PageHeader title="Agent topology" description="Registered agent identities and their recorded model assignments." /><div className="split">
    <Panel title="Registered relationships"><div ref={graph} className="surface panel-body stack"><div className="row"><SearchInput label="Find an agent node" value={find} onChange={setFind} />
      <button className="icon-button" aria-label="Zoom out" onClick={() => setZoom(value => Math.max(.4, value - .2))}><Minus size={16} /></button>
      <button className="icon-button" aria-label="Zoom in" onClick={() => setZoom(value => Math.min(3, value + .2))}><Plus size={16} /></button>
      <button className="button" onClick={() => { setZoom(1); setFit(value => value + 1); }}>Fit view</button><button className="icon-button" aria-label="Toggle fullscreen" onClick={() => void toggleFullscreen()}><Maximize size={16} /></button></div>
      {error && <p className="notice" role="alert">{error}</p>}
      {list.isError ? <ErrorState error={list.error} /> : list.isPending ? <Loading /> : agents.length ? <Suspense fallback={<Loading />}><Chart key={fit} graph label="Registered agents and their assigned model profiles. A table follows the graph." config={chart} onSelect={name => { const node = agents.find(item => name === `${item.name} · ${compactId(item.id)}`); if (node) setSelected(node.id); }} /></Suspense> : <EmptyState title="No agent nodes" detail="Register agents or change the search filter." />}
    </div></Panel><Panel title="Node details">{current ? <div className="stack"><Details fields={[
      ['Agent', current.name], ['Status', <Badge value={current.status} />], ['Risk', <Badge value={current.risk} />], ['Model profile', current.model_profile_id], ['Last heartbeat', <DateTime value={current.last_heartbeat_at} />],
    ]} /><button className="button" onClick={() => navigate(`/agents/${current.id}`, { state: { from: location.pathname } })}>Open agent</button>
      <h3>Recorded run links</h3>{related.isPending ? <Loading /> : related.isError ? <ErrorState error={related.error} /> : <DataTable label="Recorded agent runs" rows={related.data} rowKey={row => row.id} columns={[
        { title: 'Run', render: row => <code>{compactId(row.id)}</code> }, { title: 'Parent run', render: row => <code>{row.parent_run_id ? compactId(row.parent_run_id) : 'Root run'}</code> },
      ]} />}</div> : <EmptyState title="Select a node" detail="Choose an agent in the graph or relationship table." />}</Panel></div>
    <Panel title="Agent relationship table" flush><DataTable label="Accessible topology data" rows={agents} rowKey={row => row.id} columns={[
      { title: 'Agent', render: row => <button className="table-link" onClick={() => setSelected(row.id)}>{row.name}</button> },
      { title: 'Status', render: row => <Badge value={row.status} /> }, { title: 'Risk', render: row => <Badge value={row.risk} /> },
      { title: 'Assigned model profile', render: row => <code>{row.model_profile_id ?? 'Unassigned'}</code> },
    ]} /></Panel><p className="small muted">User, policy, MCP tool, and data source edges require registered topology data from the gateway.</p>
  </div>;
}
