import { useState, type FormEvent } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { z } from 'zod';
import { permitted } from '../app/navigation';
import { useApi, useSession, useTenantRequest } from '../app/session';
import { Badge, Confirm, DataTable, DateTime, Details, ErrorState, Loading, Modal, PageHeader, Pagination, Panel, Select, textLabel } from '../components/ui';
import { approval, id, paginated, policy, simulation } from '../services/contracts';
import { errorText, type ApiBody } from '../services/http';
import type { ApiSchemas } from '../services/api.generated';

export { Mcp } from './Mcp';
const short = (value: string) => value.slice(0, 12);
const pending = ['PENDING', 'PARTIALLY_APPROVED'];
const all = { value: '', label: 'All statuses' };
type Approval = z.infer<typeof approval>;

export function Approvals() {
  const { user } = useSession();
  const request = useTenantRequest();
  const [params] = useSearchParams();
  const [status, setStatus] = useState(params.has('id') ? '' : 'PENDING');
  const [page, setPage] = useState(1);
  const [selected, setSelected] = useState(params.get('id') ?? '');
  const [confirmed, setConfirmed] = useState<Approval>();
  const [command, setCommand] = useState<'approve' | 'reject'>();
  const [reason, setReason] = useState('');
  const [notice, setNotice] = useState('');
  const rows = useApi('/api/v1/approvals', paginated(approval), { query: { page, status }, interval: 20_000 });
  const lookup = useApi('/api/v1/approvals/{approval_id}', approval, { params: { approval_id: selected }, enabled: id.safeParse(selected).success });
  const detail = (confirmed?.id === selected ? confirmed : undefined) ?? lookup.data ?? rows.data?.items.find(row => row.id === selected);
  return <div className="stack"><PageHeader title="Human approvals" description="Review requests before the gateway authorizes a restricted action." />
    {notice && <p className="notice" role="status">{notice}</p>}
    <Panel title="Approval queue" flush><div className="toolbar"><Select label="Status" value={status} options={[all, ...pending, 'APPROVED', 'REJECTED', 'EXPIRED', 'CONSUMED', 'CANCELLED']}
      onChange={event => { setStatus(event.target.value); setPage(1); setSelected(''); }} /></div>
      {rows.isPending ? <Loading /> : rows.isError ? <ErrorState error={rows.error} retry={() => void rows.refetch()} /> : <><DataTable label="Human approvals" rows={rows.data.items} rowKey={row => row.id} columns={[
        { title: 'Request', render: row => <button className="table-link mono" onClick={() => { setSelected(row.id); setConfirmed(undefined); }}>{short(row.id)}</button> },
        { title: 'Agent', render: row => <code>{short(row.agent_id)}</code> }, { title: 'Tool', render: row => <code>{short(row.tool_id)}</code> },
        { title: 'Risk', render: row => row.risk_score }, { title: 'Status', render: row => <Badge value={row.status} /> }, { title: 'Expires', render: row => <DateTime value={row.expires_at} /> },
      ]} /><Pagination page={page} count={rows.data.total} previous={page > 1 ? () => setPage(page - 1) : undefined} next={page * rows.data.page_size < rows.data.total ? () => setPage(page + 1) : undefined} /></>}
    </Panel>
    {selected && !detail && <Modal title="Approval request" description="Loading the selected request from the gateway." open onOpenChange={() => setSelected('')} drawer>
      {!id.safeParse(selected).success ? <p role="alert">Invalid approval identifier.</p> : lookup.isError ? <ErrorState error={lookup.error} /> : <Loading />}
    </Modal>}
    {detail && <Modal title="Review approval request" description="Inspect the exact action digest and sanitized argument preview." open onOpenChange={() => { setSelected(''); setReason(''); }} drawer>
      <Badge value={detail.status} /><Details fields={[
        ['Approval', <code>{detail.id}</code>], ['Agent', <Link to={`/agents/${detail.agent_id}`}><code>{detail.agent_id}</code></Link>], ['Execution', <code>{detail.execution_id}</code>],
        ['Tool', <code>{detail.tool_id}</code>], ['Tool version', detail.tool_version], ['Destination', detail.destination], ['Risk score', detail.risk_score],
        ['Policy', detail.policy_version], ['Action digest', <code>{detail.action_digest}</code>], ['Created', <DateTime value={detail.created_at} />],
        ['Expires', <DateTime value={detail.expires_at} />], ['Resolved', <DateTime value={detail.resolved_at} />], ['Consumed', <DateTime value={detail.consumed_at} />],
        ['Reviewers', `${detail.approver_ids.length} / ${detail.required_approvals}`],
      ]} /><details><summary>Sanitized arguments</summary><pre>{JSON.stringify(detail.requested_arguments, null, 2)}</pre></details>
      {detail.approver_ids.length > 0 && <details><summary>Recorded reviewers</summary><ul>{detail.approver_ids.map(value => <li key={value}><code>{value}</code></li>)}</ul></details>}
      {pending.includes(detail.status) && permitted(user, 'approvals:action') && <><label className="field">Review note, optional<textarea className="area" maxLength={500} value={reason} onChange={event => setReason(event.target.value)} /></label>
        <div className="row"><button className="button primary" onClick={() => setCommand('approve')}>Approve request</button><button className="button danger" onClick={() => setCommand('reject')}>Reject request</button></div></>}
      <p className="small muted">A chronological review timeline requires linked audit evidence.</p>
    </Modal>}
    {command && detail && <Confirm title={`${textLabel(command)} this request`} detail={`Confirm your decision for action ${short(detail.action_digest)}. The gateway verifies your authority and the request state.`}
      action={`${textLabel(command)} request`} danger={command === 'reject'} close={() => setCommand(undefined)} onConfirm={async () => {
        const route = command === 'approve' ? '/api/v1/approvals/{approval_id}/approve' : '/api/v1/approvals/{approval_id}/reject';
        const result = await request('post', route, approval, { params: { approval_id: detail.id }, body: { reason: reason.trim() || null } });
        setConfirmed(result); setReason(''); setNotice(`Gateway decision: ${textLabel(result.status)}.`); await lookup.refetch();
      }} />}
  </div>;
}

type Policy = z.infer<typeof policy>;
type PolicyVersion = Policy['versions'][number];
const scopes = ['TENANT', 'AGENT', 'TOOL'] as const;
const effects = ['ALLOW', 'DENY', 'REQUIRE_APPROVAL'] as const;
const draft = z.object({ name: z.string().trim().min(1).max(100), description: z.string().max(500), scope: z.enum(scopes), effect: z.enum(effects),
  priority: z.coerce.number().int().min(1).max(10_000), reason: z.string().trim().min(1).max(500), target: z.string().trim().max(150), minRisk: z.string() })
  .refine(value => value.scope === 'TENANT' || (value.scope === 'AGENT' ? id.safeParse(value.target).success : /^[A-Za-z0-9:_.-]{1,150}$/.test(value.target)))
  .refine(value => !value.minRisk || z.coerce.number().min(0).max(100).safeParse(value.minRisk).success);

function PolicyEditor({ close, refresh }: { close: () => void; refresh: () => void }) {
  const request = useTenantRequest();
  const [scope, setScope] = useState('TENANT');
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState('');
  const [simulationResult, setSimulation] = useState<z.infer<typeof simulation>>();
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const parsed = draft.safeParse(Object.fromEntries(new FormData(event.currentTarget)));
    if (!parsed.success) { setNotice('Check the name, reason, priority, and scope-specific target.'); return; }
    const { name, description, scope, effect, priority, reason, target, minRisk } = parsed.data;
    const conditions = { ...(scope === 'AGENT' ? { agent_ids: [target] } : {}), ...(scope === 'TOOL' ? { tool_names: [target] } : {}),
      ...(minRisk ? { min_risk_score: Number(minRisk) } : {}) };
    const rule_definition: ApiBody<'/api/v1/policies', 'post'>['rule_definition'] = {
      schema_version: '1.0', rules: [{ rule_id: 'rule-1', name, scope, effect, priority, reason, enabled: true, conditions }],
    };
    const action = (event.nativeEvent as SubmitEvent).submitter?.getAttribute('value');
    setBusy(true); setNotice(''); setSimulation(undefined);
    try {
      if (action === 'simulate') setSimulation(await request('post', '/api/v1/policies/simulate', simulation, { body: {
        draft_rule_definition: rule_definition, ...(scope === 'AGENT' ? { agent_id: target } : {}), ...(scope === 'TOOL' ? { tool_name: target } : {}), signals: { data_classification: 'PUBLIC' },
      } }));
      else { await request('post', '/api/v1/policies', policy, { body: { name, description, target_type: scope, priority, rule_definition, activate: false } }); refresh(); close(); }
    } catch (error) { setNotice(errorText(error)); } finally { setBusy(false); }
  }
  return <Modal title="New policy draft" description="Define, simulate, and save a declarative rule for review." open onOpenChange={() => { if (!busy) close(); }} drawer>
    <form className="stack" onSubmit={event => void submit(event)}><label className="field">Policy name<input className="input" name="name" required maxLength={100} /></label>
      <label className="field">Description<input className="input" name="description" maxLength={500} /></label>
      <div className="split equal"><Select label="Scope" name="scope" options={scopes} value={scope} onChange={event => setScope(event.target.value)} /><Select label="Enforcement" name="effect" options={effects} /></div>
      <label className="field">{scope === 'AGENT' ? 'Agent ID' : scope === 'TOOL' ? 'Tool name' : 'Target'}<input className="input mono" name="target" maxLength={150} readOnly={scope === 'TENANT'} required={scope !== 'TENANT'} /></label>
      <div className="split equal"><label className="field">Priority<input className="input" name="priority" required type="number" min={1} max={10000} defaultValue={100} /></label>
        <label className="field">Minimum risk, optional<input className="input" name="minRisk" type="number" min={0} max={100} step="any" /></label></div>
      <label className="field">Rule reason<textarea className="area" name="reason" maxLength={500} required /></label>
      {notice && <p className="notice" role="alert">{notice}</p>}
      {simulationResult && <Details fields={[
        ['Simulated decision', <Badge value={simulationResult.decision} />], ['Risk', simulationResult.risk.risk_score], ['Matched rules', simulationResult.policy.matched_rules.join(', ') || null],
      ]} />}
      <div className="row"><button className="button" value="simulate" disabled={busy}>Simulate rule</button><button className="button primary" value="save" disabled={busy}>Save draft</button></div>
    </form>
  </Modal>;
}

function PolicyDetail({ item, close, refresh }: { item: Policy; close: () => void; refresh: () => void }) {
  const { user } = useSession();
  const request = useTenantRequest();
  const [version, setVersion] = useState(String(item.active_version ?? item.versions[0]?.version_number ?? ''));
  const [compare, setCompare] = useState('');
  const [activate, setActivate] = useState(false);
  const [editing, setEditing] = useState(false);
  const options = item.versions.map(value => ({ value: String(value.version_number), label: `Version ${value.version_number}${value.is_active ? ' (active)' : ''}` }));
  const selected = item.versions.find(value => String(value.version_number) === version);
  const comparison = item.versions.find(value => String(value.version_number) === compare);
  const rules = (value: NonNullable<typeof selected>) => <DataTable label={`Rules for version ${value.version_number}`} rows={value.rule_definition.rules} rowKey={row => row.rule_id} columns={[
    { title: 'Rule', render: row => row.name }, { title: 'Scope', render: row => textLabel(row.scope) }, { title: 'Action', render: row => <Badge value={row.effect} /> },
    { title: 'Priority', render: row => row.priority }, { title: 'Conditions', render: row => <details><summary>Inspect</summary><pre>{JSON.stringify(row.conditions, null, 2)}</pre></details> },
  ]} />;
  return <><Modal title={item.name} description="Inspect versioned declarative rules before activation." open onOpenChange={close} drawer>
    <Details fields={[
      ['Status', <Badge value={item.status} />], ['Priority', item.priority], ['Scope', item.target_type], ['Active version', item.active_version], ['Description', item.description || null],
    ]} />
    {options.length > 0 && <div className="row"><Select label="Version" options={options} value={version} onChange={event => setVersion(event.target.value)} />
      <Select label="Compare with" options={[{ value: '', label: 'Select version' }, ...options]} value={compare} onChange={event => setCompare(event.target.value)} /></div>}
    {selected && <Panel title={`Version ${selected.version_number}`} flush>{rules(selected)}</Panel>}
    {comparison && comparison !== selected && <Panel title={`Comparison · version ${comparison.version_number}`} flush>{rules(comparison)}</Panel>}
    <div className="row">{selected && selected.rule_definition.rules.some(rule => rule.scope !== 'PLATFORM_MANDATORY') && permitted(user, 'policies:write') &&
      <button className="button" onClick={() => setEditing(true)}>Create draft from this version</button>}
      {selected && !selected.is_active && permitted(user, 'policies:publish') && <button className="button primary" onClick={() => setActivate(true)}>Activate version {selected.version_number}</button>}</div>
  </Modal>{activate && selected && <Confirm title="Activate policy version" detail={`Activate version ${selected.version_number} of ${item.name} for future gateway policy decisions.`} action="Activate version" close={() => setActivate(false)}
    onConfirm={async () => { await request('post', '/api/v1/policies/{policy_id}/activate', policy,
      { params: { policy_id: item.id }, body: { version_number: selected.version_number } }); refresh(); }} />}
    {editing && selected && <VersionEditor item={item} version={selected} close={() => setEditing(false)} updated={value => { setVersion(String(value)); refresh(); }} />}
  </>;
}

function VersionEditor({ item, version, close, updated }: { item: Policy; version: PolicyVersion; close: () => void; updated: (version: number) => void }) {
  const request = useTenantRequest();
  const eligible = version.rule_definition.rules.filter(rule => rule.scope !== 'PLATFORM_MANDATORY');
  const [ruleId, setRuleId] = useState(eligible[0]?.rule_id ?? '');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const rule = eligible.find(item => item.rule_id === ruleId);
  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!rule) return;
    const parsed = z.object({ effect: z.enum(effects), priority: z.coerce.number().int().min(1).max(10_000),
      reason: z.string().trim().min(1).max(500) }).safeParse(Object.fromEntries(new FormData(event.currentTarget)));
    if (!parsed.success) { setError('Check the enforcement action, priority, and reason.'); return; }
    setBusy(true); setError('');
    try {
      const result = await request('post', '/api/v1/policies', policy, { body: {
        name: item.name, description: item.description, policy_type: item.policy_type, target_type: item.target_type, priority: item.priority, activate: false,
        rule_definition: { schema_version: '1.0', rules: version.rule_definition.rules.map(value => ({
          ...value, ...(value.rule_id === rule.rule_id ? parsed.data : {}), conditions: value.conditions as ApiSchemas['PolicyCondition'],
        })) },
      } });
      updated(Math.max(...result.versions.map(value => value.version_number))); close();
    } catch (failure) { setError(errorText(failure)); } finally { setBusy(false); }
  }
  return <Modal open title="Edit as a new policy version" description="Save a new draft with the selected rule changes. Activation requires a separate decision." onOpenChange={() => { if (!busy) close(); }}>
    <Select label="Rule to edit" options={eligible.map(value => ({ value: value.rule_id, label: value.name }))} value={ruleId} onChange={event => setRuleId(event.target.value)} disabled={busy} />
    {rule && <form key={rule.rule_id} className="stack" onSubmit={event => void save(event)}>
      <Select name="effect" label="Enforcement" options={effects} defaultValue={rule.effect} />
      <label className="field">Priority<input className="input" name="priority" type="number" min={1} max={10000} defaultValue={rule.priority} required /></label>
      <label className="field">Rule reason<textarea className="area" name="reason" maxLength={500} defaultValue={rule.reason} required /></label>
      {error && <p className="notice" role="alert">{error}</p>}<button className="button primary" disabled={busy}>Save draft version</button>
    </form>}
  </Modal>;
}

export function Policies() {
  const { user } = useSession();
  const [params] = useSearchParams();
  const [selected, setSelected] = useState(() => {
    const initial = id.safeParse(params.get('id'));
    return initial.success ? initial.data : '';
  });
  const [editing, setEditing] = useState(false);
  const list = useApi('/api/v1/policies', policy.array(), {});
  const detail = list.data?.find(row => row.id === selected);
  return <div className="stack"><PageHeader title="Security policies" description="Inspect and compare versions of workspace enforcement rules." actions={permitted(user, 'policies:write') ?
    <button className="button primary" onClick={() => setEditing(true)}>New policy draft</button> : undefined} />
    <Panel title="Policy registry" flush>{list.isPending ? <Loading /> : list.isError ? <ErrorState error={list.error} retry={() => void list.refetch()} /> : <DataTable label="Security policy registry" rows={list.data} rowKey={row => row.id} columns={[
      { title: 'Policy', render: row => <button className="table-link" onClick={() => setSelected(row.id)}>{row.name}</button> }, { title: 'Scope', render: row => textLabel(row.target_type) },
      { title: 'Status', render: row => <Badge value={row.status} /> }, { title: 'Priority', render: row => row.priority }, { title: 'Active version', render: row => row.active_version ?? '—' },
    ]} />}</Panel>
    {editing && <PolicyEditor close={() => setEditing(false)} refresh={() => void list.refetch()} />}
    {selected && list.data && !detail && <p className="notice" role="status">The selected policy is no longer in the workspace registry.</p>}
    {detail && <PolicyDetail item={detail} close={() => setSelected('')} refresh={() => void list.refetch()} />}
  </div>;
}
