import { useState, type FormEvent } from 'react';
import { Link, useLocation, useParams } from 'react-router-dom';
import { z } from 'zod';
import { permitted } from '../app/navigation';
import { useApi, useSession, useTenantRequest } from '../app/session';
import { Badge, Confirm, DataTable, DateTime, Details, EmptyState, ErrorState, Loading, Modal, PageHeader, Panel, Select, textLabel } from '../components/ui';
import { agent, candidate, catalog, execution, id, integration, modelProfile, severity, tool } from '../services/contracts';
import { errorText } from '../services/http';

const short = (value: string) => value.slice(0, 12);
type Integration = z.infer<typeof integration>;
type Candidate = z.infer<typeof candidate>;
const registration = z.object({ name: z.string().trim().min(1).max(100), endpoint: z.string().url().max(500).refine(value => {
  try { const url = new URL(value); return url.protocol === 'https:' && !url.username && !url.password && !url.hash && !url.search; } catch { return false; }
}), bearer: z.string().min(1).max(4096) });

function IntegrationForm({ item, close, refresh }: { item?: Integration; close: () => void; refresh: () => void }) {
  const request = useTenantRequest();
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState('');
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const node = event.currentTarget;
    const data = Object.fromEntries(new FormData(node));
    const submission = item
      ? { integrationId: item.id, parsed: registration.pick({ bearer: true }).safeParse(data) }
      : { integrationId: null, parsed: registration.safeParse(data) };
    if (!submission.parsed.success) { setNotice('Enter a valid credential and, for registration, an approved HTTPS endpoint.'); return; }
    node.reset(); setNotice(''); setBusy(true);
    try {
      if (submission.integrationId !== null) await request('post', '/api/v1/mcp/integrations/{integration_id}/credentials/rotate', integration,
        { params: { integration_id: submission.integrationId }, body: submission.parsed.data });
      else await request('post', '/api/v1/mcp/integrations', integration, { body: submission.parsed.data });
      refresh(); close();
    } catch (error) { setNotice(errorText(error)); } finally { setBusy(false); }
  }
  return <Modal title={item ? 'Rotate integration credential' : 'Register MCP integration'} open onOpenChange={() => { if (!busy) close(); }}
    description={item ? 'Rotation replaces the existing credential and clears discovery results.' : 'The gateway validates the origin and requires independent approval before discovery.'}>
    <form className="stack" autoComplete="off" onSubmit={event => void submit(event)}>
      {!item && <><label className="field">Integration name<input name="name" className="input" required maxLength={100} /></label>
        <label className="field">Approved HTTPS endpoint<input type="url" name="endpoint" className="input mono" required maxLength={500} /></label></>}
      <label className="field">New bearer credential<input type="password" autoComplete="new-password" name="bearer" className="input" required maxLength={4096} /></label>
      {notice && <p className="notice" role="alert">{notice}</p>}<button className="button primary" disabled={busy}>{item ? 'Confirm rotation' : 'Register integration'}</button>
    </form>
  </Modal>;
}

function schemaProperties(value: Record<string, unknown> | null | undefined) {
  const properties = z.record(z.string(), z.object({ type: z.union([z.string(), z.string().array()]).optional() })).safeParse(value?.properties);
  if (!properties.success || !Object.keys(properties.data).length) return 'No declared properties';
  return <ul>{Object.entries(properties.data).map(([name, type]) => <li key={name}><code>{name}</code> · {Array.isArray(type.type) ? type.type.join(' or ') : type.type ?? 'unspecified'}</li>)}</ul>;
}

function ToolDrawer({ item, selected, close }: { item: Integration; selected: Candidate; close: () => void }) {
  const { user } = useSession();
  const request = useTenantRequest();
  const [reviewed, setReviewed] = useState<z.infer<typeof tool>>();
  const [risk, setRisk] = useState(severity.exclude(['INFO']).parse('MEDIUM'));
  const [readonly, setReadOnly] = useState(false);
  const [review, setReview] = useState(false);
  const [agentId, setAgent] = useState('');
  const [grant, setGrant] = useState<boolean>();
  const [notice, setNotice] = useState('');
  const canGrant = permitted(user, 'agents:read') && permitted(user, 'agents:write');
  const agents = useApi('/api/v1/agents', agent.array(), { enabled: Boolean(reviewed) && canGrant });
  return <><Modal title={selected.tool.name} description="Review the declared input and output structures before granting tool access." open onOpenChange={close} drawer>
    <Details fields={[
      ['Manifest hash', <code>{selected.digest}</code>], ['Input properties', schemaProperties(selected.tool.inputSchema)],
      ['Output properties', schemaProperties(selected.tool.outputSchema)], ['Reviewed risk', reviewed?.risk],
      ['Requires approval', reviewed ? (reviewed.requires_approval ? 'Yes' : 'No') : null], ['Capability', reviewed?.capability],
    ]} />
    {permitted(user, 'policies:publish') && item.status === 'APPROVED' && <><Select label="Risk classification" options={severity.options.filter(value => value !== 'INFO')} value={risk} onChange={event => setRisk(severity.exclude(['INFO']).parse(event.target.value))} />
      {selected.tool.annotations?.readOnlyHint && <label className="row"><input type="checkbox" checked={readonly} onChange={event => setReadOnly(event.target.checked)} /> Review as read-only</label>}
      <button className="button primary" onClick={() => setReview(true)}>Review tool version</button></>}
    {reviewed && canGrant && <><Select label="Agent to grant" options={[{ value: '', label: 'Select an agent' }, ...(agents.data ?? []).map(row => ({ value: row.id, label: row.name }))]} value={agentId} onChange={event => setAgent(event.target.value)} />
      <div className="row"><button className="button" disabled={!agentId} onClick={() => setGrant(true)}>Grant capability</button><button className="button danger" disabled={!agentId} onClick={() => setGrant(false)}>Revoke capability</button></div></>}
    {notice && <p className="notice" role="status">{notice}</p>}
  </Modal>
    {review && <Confirm title="Publish reviewed tool version" detail={`Review ${selected.tool.name} from ${item.name} using the displayed manifest digest.`} action="Publish review" close={() => setReview(false)} onConfirm={async () => {
      setReviewed(await request('post', '/api/v1/mcp/integrations/{integration_id}/tools/{name}/review', tool,
        { params: { integration_id: item.id, name: selected.tool.name }, body: { digest: selected.digest, risk, read_only: readonly } }));
    }} />}
    {grant !== undefined && reviewed && <Confirm title={grant ? 'Grant tool capability' : 'Revoke tool capability'} detail={`Apply the selected capability change for ${selected.tool.name} and ${agents.data?.find(row => row.id === agentId)?.name ?? 'the selected agent'}.`}
      action={grant ? 'Grant capability' : 'Revoke capability'} danger={!grant} close={() => setGrant(undefined)} onConfirm={async () => {
        await request('put', '/api/v1/mcp/integrations/{integration_id}/tools/{tool_id}/agents/{agent_id}', z.object({ enabled: z.boolean() }),
          { params: { integration_id: item.id, tool_id: reviewed.id, agent_id: agentId }, body: { enabled: grant } }); setNotice('The gateway confirmed the capability change.');
      }} />}
  </>;
}

function IntegrationDetail({ item, refresh }: { item: Integration; refresh: () => void }) {
  const { user } = useSession();
  const request = useTenantRequest();
  const [action, setAction] = useState<'approve' | 'discover' | 'revoke'>();
  const [candidates, setCandidates] = useState<Candidate[]>();
  const [selected, setSelected] = useState<Candidate>();
  const [rotate, setRotate] = useState(false);
  const [notice, setNotice] = useState('');
  const canAudit = permitted(user, 'audit:read');
  const params = { integration_id: item.id };
  const history = useApi('/api/v1/mcp/integrations/{integration_id}/history', execution.array(), { params, enabled: canAudit });
  const inventory = useApi('/api/v1/mcp/integrations/{integration_id}/tools', tool.array(), { params });
  const published = permitted(user, 'policies:publish');
  const credentialAccess = permitted(user, 'credentials:manage');
  const approved = item.status === 'APPROVED';
  return <div className="stack"><Panel title="Connection and authorization" actions={<Badge value={item.health} dot />}>
    <div className="stack"><Details fields={[
      ['Integration', item.name], ['Registered endpoint', <code>{item.endpoint}</code>], ['Status', <Badge value={item.status} />], ['Last health check', <DateTime value={item.checked_at} />],
    ]} /><div className="row">{published && item.status === 'PENDING_APPROVAL' && <button className="button primary" onClick={() => setAction('approve')}>Review for approval</button>}
      {published && approved && <button className="button" onClick={() => setAction('discover')}>Test connection and discover tools</button>}
      {credentialAccess && approved && <><button className="button" onClick={() => setRotate(true)}>Rotate credential</button><button className="button danger" onClick={() => setAction('revoke')}>Revoke integration</button></>}</div>
      {notice && <p className="notice" role="status">{notice}</p>}</div>
  </Panel><Panel title="Reviewed tool catalog" flush>
    {inventory.isError ? <ErrorState error={inventory.error} /> : inventory.isPending ? <Loading /> : <DataTable label="Reviewed tools" rows={inventory.data} rowKey={row => row.id} columns={[
      { title: 'Tool', render: row => row.name }, { title: 'Version', render: row => <code>{row.version}</code> }, { title: 'Risk', render: row => <Badge value={row.risk} /> },
      { title: 'Approval', render: row => row.requires_approval ? 'Required' : 'Not required' },
    ]} />}
  </Panel><Panel title="Authorized discovery results" flush>
    {candidates ? <DataTable label="Discovered MCP tools" rows={candidates} rowKey={row => row.digest} columns={[
      { title: 'Tool', render: row => <button className="table-link" onClick={() => setSelected(row)}>{row.tool.name}</button> },
      { title: 'Upstream read-only declaration', render: row => row.tool.annotations?.readOnlyHint ? 'Yes' : 'Unspecified' },
      { title: 'Manifest hash', render: row => <code>{short(row.digest)}</code> },
    ]} /> : <EmptyState title="No discovery results available" detail="A publisher can run authorized discovery for this approved, registered integration." />}
  </Panel><Panel title="Recent integration executions" flush>
    {!canAudit ? <EmptyState title="Audit access required" detail="Execution history is restricted to audit readers." /> : history.isPending ? <Loading /> : history.isError ? <ErrorState error={history.error} /> :
      <DataTable label="MCP integration history" rows={history.data} rowKey={row => row.id} columns={[
        { title: 'Execution', render: row => <code>{short(row.id)}</code> }, { title: 'Tool', render: row => <code>{row.tool_id ? short(row.tool_id) : '—'}</code> },
        { title: 'Status', render: row => <Badge value={row.status} /> }, { title: 'Decision', render: row => <Badge value={row.decision} /> }, { title: 'Started', render: row => <DateTime value={row.created_at} /> },
      ]} />}
  </Panel>
    {action && <Confirm title={action === 'discover' ? 'Authorize discovery' : `${textLabel(action)} registered integration`}
      detail={action === 'discover' ? `Authorize the gateway to contact the approved endpoint registered for ${item.name}.` : `${textLabel(action)} ${item.name} in this workspace.`}
      action={action === 'discover' ? 'Run discovery' : `${textLabel(action)} integration`} danger={action === 'revoke'} close={() => setAction(undefined)} onConfirm={async () => {
        if (action === 'discover') { const result = await request('post', '/api/v1/mcp/integrations/{integration_id}/discover', catalog, { params }); setCandidates(result.candidates); setNotice(`Gateway discovery result: ${textLabel(result.health)}.`); }
        else { const route = action === 'revoke' ? '/api/v1/mcp/integrations/{integration_id}/credentials/revoke' : '/api/v1/mcp/integrations/{integration_id}/approve';
          const result = await request('post', route, integration, { params }); setNotice(`Integration status: ${textLabel(result.status)}.`); }
        refresh();
      }} />}
    {rotate && <IntegrationForm item={item} close={() => setRotate(false)} refresh={() => { setCandidates(undefined); refresh(); }} />}
    {selected && <ToolDrawer item={item} selected={selected} key={selected.digest} close={() => setSelected(undefined)} />}
  </div>;
}

export function Mcp() {
  const { '*': selected } = useParams();
  const isIntegrations = useLocation().pathname === '/integrations';
  const { user } = useSession();
  const [adding, setAdding] = useState(false);
  const list = useApi('/api/v1/mcp/integrations', integration.array(), { enabled: !selected });
  const detail = useApi('/api/v1/mcp/integrations/{integration_id}', integration, { params: { integration_id: selected ?? '' }, enabled: id.safeParse(selected).success });
  const modelProfiles = useApi('/api/v1/llm/profiles', modelProfile.array(), { enabled: isIntegrations && permitted(user, 'agents:read') });
  const item = detail.data;
  return <div className="stack"><PageHeader title={item?.name ?? (isIntegrations ? 'Integrations' : 'MCP & tool security')} description="Inspect registered servers, connectivity, and reviewed tool capabilities."
    actions={selected ? <Link className="button" to="/mcp">Back to MCP servers</Link> : permitted(user, 'credentials:manage') ? <button className="button primary" onClick={() => setAdding(true)}>Register integration</button> : undefined} />
    {selected ? item ? <IntegrationDetail key={item.id} item={item} refresh={() => void detail.refetch()} /> : !id.safeParse(selected).success ?
      <EmptyState title="Invalid integration identifier" detail="Choose a registered server from the workspace list." /> : detail.isError ? <ErrorState error={detail.error} /> : <Loading /> :
      list.isPending ? <Loading /> : list.isError ? <ErrorState error={list.error} retry={() => void list.refetch()} /> : <Panel title="Registered MCP servers" flush><DataTable label="MCP integrations" rows={list.data} rowKey={row => row.id} columns={[
        { title: 'Integration', render: row => <Link to={`/mcp/${row.id}`}>{row.name}</Link> }, { title: 'Status', render: row => <Badge value={row.status} /> },
        { title: 'Health', render: row => <Badge value={row.health} dot /> }, { title: 'Checked', render: row => <DateTime value={row.checked_at} /> },
      ]} /></Panel>}
    {isIntegrations && <Panel title="LLM provider profiles" flush>{!permitted(user, 'agents:read') ? <EmptyState title="Agent read permission required" detail="Model profile inventory is protected by the agent read permission." /> :
      modelProfiles.isPending ? <Loading /> : modelProfiles.isError ? <ErrorState error={modelProfiles.error} /> : <DataTable label="LLM provider profiles" rows={modelProfiles.data} rowKey={row => row.id} columns={[
        { title: 'Profile', render: row => row.name }, { title: 'Provider', render: row => textLabel(row.provider) }, { title: 'Approval', render: row => <Badge value={row.approved ? 'APPROVED' : 'PENDING'} /> },
      ]} />}</Panel>}
    {adding && <IntegrationForm close={() => setAdding(false)} refresh={() => void list.refetch()} />}
  </div>;
}
