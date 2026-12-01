import { Download, Pause, Play, Radio } from 'lucide-react';
import { useDeferredValue, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { permitted } from '../app/navigation';
import { useApi, useSession } from '../app/session';
import { Badge, DataTable, DateTime, Details, EmptyState, ErrorState, Loading, Modal, PageHeader, Pagination, Panel, SearchInput, Select, textLabel } from '../components/ui';
import { useSecurityStream } from '../hooks/useSecurityStream';
import { agent, decision, event, events, id, paginated, risk, securityScan, securityScanDetail, severity, trace, type AuditEvent } from '../services/contracts';
import { apiOpen, errorText } from '../services/http';
import type { ApiSchemas } from '../services/api.generated';

const all = { value: '', label: 'All' };
const tracePattern = /^[a-f0-9]{32}$/;
const isDate = (value: string) => /^\d{4}-\d{2}-\d{2}$/.test(value) && Number.isFinite(Date.parse(value));
const windowStart = (value: string) => isDate(value) ? `${value}T00:00:00Z` : undefined;
const windowEnd = (value: string) => isDate(value) ? new Date(Date.parse(value) + 86_400_000).toISOString() : undefined;
const shorten = (id: string) => id.slice(0, 12);

function EventTable({ rows, onOpen }: { rows: AuditEvent[]; onOpen: (record: AuditEvent) => void }) {
  return <DataTable label="Security events" rows={rows} rowKey={row => row.event_id} columns={[
    { title: 'Time', render: row => <DateTime value={row.timestamp} /> },
    { title: 'Event', render: row => <button className="table-link" onClick={() => onOpen(row)}>{textLabel(row.event_type)}</button> },
    { title: 'Severity', render: row => <Badge value={row.severity} /> }, { title: 'Decision', render: row => <Badge value={row.decision} /> },
    { title: 'Agent', render: row => <code>{row.agent_id ? shorten(row.agent_id) : '—'}</code> },
    { title: 'Trace', render: row => <code>{shorten(row.trace_id)}</code> },
  ]} />;
}

export function EventDrawer({ item, close }: { item: AuditEvent; close: () => void }) {
  const result = useApi('/api/v1/traces/{trace_id}', trace, { params: { trace_id: item.trace_id } });
  const timeline = (result.data?.items ?? []).filter(record => !item.execution_id || !record.execution_id || record.execution_id === item.execution_id);
  return <Modal open onOpenChange={open => { if (!open) close(); }} title={textLabel(item.event_type)} description="Sanitized audit evidence supplied by the gateway." drawer>
    <div className="row"><Badge value={item.severity} /><Badge value={item.decision} /></div>
    <Details fields={[
      ['Event', <code>{item.event_id}</code>], ['Trace', <code>{item.trace_id}</code>], ['Execution', item.execution_id ? <code>{item.execution_id}</code> : null],
      ['Agent', item.agent_id ? <Link to={`/agents/${item.agent_id}`} onClick={close}><code>{item.agent_id}</code></Link> : null], ['Actor', <code>{item.actor_id}</code>],
      ['Risk score', item.risk_score], ['Policy', item.policy_version], ['Recorded', <DateTime value={item.timestamp} />],
      ['Ledger sequence', item.sequence], ['Record hash', <code>{item.record_hash}</code>], ['Previous hash', <code>{item.previous_hash}</code>],
    ]} />
    <details><summary>Sanitized metadata</summary><Details fields={Object.entries(item.metadata).map(([name, value]) => [textLabel(name), String(value)])} /></details>
    <Panel title="Recorded timeline">
      {result.isPending ? <Loading /> : result.isError ? <ErrorState error={result.error} /> : <ul className="timeline">{timeline.map(record => <li key={record.event_id}>
        <span className="dot" aria-hidden="true" /><div><div className="spread"><strong className="small">{textLabel(record.event_type)}</strong><Badge value={record.decision} /></div>
          <DateTime value={record.timestamp} />{typeof record.metadata.duration_ms === 'number' && <span className="small"> · {record.metadata.duration_ms} ms</span>}</div></li>)}</ul>}
      <p className="small muted">Only gateway-recorded stages and durations appear in this trace.</p>
      {result.data?.next_cursor && <Link onClick={close} to={`/audit?trace=${item.trace_id}`}>Page through the full trace</Link>}
    </Panel>
  </Modal>;
}

export function Live() {
  const { user } = useSession();
  const live = useSecurityStream(user.active_tenant_id);
  const [paused, setPaused] = useState<AuditEvent[] | null>(null);
  const [picked, setPicked] = useState<string>();
  const [severityFilter, setSeverity] = useState('');
  const [agentFilter, setAgent] = useState('');
  const [search, setSearch] = useState('');
  const available = live.state === 'FORBIDDEN' ? [] : paused ?? live.events;
  const agentIds = [...new Set(available.flatMap(item => item.agent_id ? [item.agent_id] : []))];
  const query = useDeferredValue(search.trim().toLowerCase());
  const visible = available.filter(item => (!severityFilter || item.severity === severityFilter) && (!agentFilter || item.agent_id === agentFilter)
    && `${item.event_type} ${item.execution_id ?? ''} ${item.trace_id}`.toLowerCase().includes(query)).slice().reverse();
  const selected = available.find(item => item.event_id === picked);
  return <div className="stack"><PageHeader title="Live activity" description="Committed security events streamed from the active workspace." actions={<>
    <Badge value={live.state} dot /><button className="button" onClick={() => setPaused(paused ? null : live.events)}>{paused ? <Play size={15} /> : <Pause size={15} />}{paused ? 'Resume' : 'Pause'}</button>
    {live.state === 'DISCONNECTED' && <button className="button" onClick={() => { setPaused(null); live.restart(); }}>Reconnect from current head</button>}</>} />
    <Panel title="Security event stream" actions={<span className="small muted row"><Radio size={15} />{paused ? 'Presentation paused' : `${available.length} of 200 retained locally`}</span>} flush>
      <div className="toolbar"><SearchInput label="Event or trace ID" value={search} onChange={setSearch} />
        <Select label="Severity" value={severityFilter} onChange={event => setSeverity(event.target.value)} options={[all, ...severity.options]} />
        <Select label="Agent" value={agentFilter} onChange={event => setAgent(event.target.value)} options={[all, ...agentIds.map(value => ({ value, label: shorten(value) }))]} /></div>
      {live.state === 'FORBIDDEN' ? <EmptyState title="Stream access ended" detail="The gateway could no longer verify access to this feed." /> : <EventTable rows={visible} onOpen={record => setPicked(record.event_id)} />}
    </Panel>{selected && <EventDrawer item={selected} close={() => setPicked(undefined)} />}</div>;
}

export function Audit() {
  const { user } = useSession();
  const [params, setParams] = useSearchParams();
  const candidate = params.get('trace') ?? '';
  const traceId = tracePattern.test(candidate) ? candidate : '';
  const selectedSeverity = severity.safeParse(params.get('severity'));
  const date = params.get('date') ?? '';
  const resource = id.safeParse(params.get('resource'));
  const selectedEvent = id.safeParse(params.get('event'));
  const linkStart = params.get('start') ?? '';
  const linkEnd = params.get('end') ?? '';
  const detectionsOnly = params.get('detections') === 'true';
  const [severityFilter, setSeverity] = useState<string>(selectedSeverity.success ? selectedSeverity.data : '');
  const [from, setFrom] = useState(isDate(date) ? date : '');
  const [through, setThrough] = useState(isDate(date) ? date : '');
  const [search, setSearch] = useState('');
  const [traceInput, setTraceInput] = useState(traceId);
  const [cursors, setCursors] = useState<string[]>([]);
  const [selected, setSelected] = useState<AuditEvent>();
  const [exportError, setExportError] = useState('');
  const [exporting, setExporting] = useState(false);
  const [exportNotice, setExportNotice] = useState('');
  const pattern = useDeferredValue(search.trim().toLowerCase());
  const filteredSeverity = severity.safeParse(severityFilter);
  const query = { limit: 50, after: cursors.at(-1), severity: filteredSeverity.success ? filteredSeverity.data : undefined,
    start: windowStart(from) ?? (Number.isFinite(Date.parse(linkStart)) ? linkStart : undefined),
    end: windowEnd(through) ?? (Number.isFinite(Date.parse(linkEnd)) ? linkEnd : undefined),
    resource_id: resource.success ? resource.data : undefined, event_id: selectedEvent.success ? selectedEvent.data : undefined,
    detections_only: detectionsOnly || undefined };
  const auditList = useApi('/api/v1/audit', events, { query, enabled: !traceId });
  const traceList = useApi('/api/v1/traces/{trace_id}', trace, { params: { trace_id: traceId }, query, enabled: Boolean(traceId) });
  const audit = traceId ? traceList : auditList;
  const visible = audit.data?.items.filter(item => `${item.event_id} ${item.event_type} ${item.trace_id} ${item.actor_id} ${item.agent_id ?? ''}`.toLowerCase().includes(pattern)) ?? [];
  function reset(field: (value: string) => void, value: string) { field(value); setCursors([]); }
  async function exportPage() {
    setExportError(''); setExportNotice(''); setExporting(true);
    try {
      const response = await apiOpen('/api/v1/audit', { tenant: user.active_tenant_id, accept: 'application/x-ndjson', query: { ...query, format: 'ndjson' } });
      if (!response.ok || !response.headers.get('content-type')?.startsWith('application/x-ndjson')) throw new Error();
      const content = await response.text();
      const lines = content.trimEnd() ? content.trimEnd().split('\n') : [];
      if (lines.length > 50 || lines.some(line => event.parse(JSON.parse(line)).tenant_id !== user.active_tenant_id)) throw new Error();
      const href = URL.createObjectURL(new Blob([content], { type: 'application/x-ndjson' }));
      const link = document.createElement('a'); link.href = href; link.download = `agentshield-audit-page-${cursors.length + 1}.ndjson`; link.click();
      window.setTimeout(() => URL.revokeObjectURL(href), 1_000);
      setExportNotice('Current audit page downloaded.');
    } catch { setExportError('The gateway could not authorize or validate this export.'); } finally { setExporting(false); }
  }
  return <div className="stack"><PageHeader title="Audit logs" description="Search tenant evidence and inspect the records behind a trace." actions={permitted(user, 'audit:export') && !traceId ?
    <button className="button" disabled={!audit.data?.items.length || exporting} onClick={() => void exportPage()}><Download size={16} /> Export current page</button> : undefined} />
    {(exportError || exportNotice) && <div className="notice" role={exportError ? 'alert' : 'status'}>{exportError || exportNotice}</div>}
    <Panel title={traceId ? `Trace ${shorten(traceId)}` : detectionsOnly ? 'Detection evidence' : 'Audit ledger'} flush>
      <div className="toolbar"><SearchInput label="Search current page" value={search} onChange={setSearch} />
        <Select label="Severity" value={severityFilter} onChange={event => reset(setSeverity, event.target.value)} options={[all, ...severity.options]} />
        <label className="field">From UTC<input className="input" type="date" value={from} onChange={event => reset(setFrom, event.target.value)} /></label>
        <label className="field">Through UTC<input className="input" type="date" value={through} min={from || undefined} onChange={event => reset(setThrough, event.target.value)} /></label>
        {(detectionsOnly || resource.success || selectedEvent.success || linkStart || linkEnd) && <button className="button" onClick={() => {
          setParams({}); setSeverity(''); setFrom(''); setThrough(''); setCursors([]);
        }}>Clear evidence filters</button>}
        <form className="row" style={{ alignItems: 'end' }} onSubmit={event => { event.preventDefault(); setCursors([]); setParams(traceInput ? { trace: traceInput } : {}); }}>
          <label className="field">Trace ID<input className="input mono" value={traceInput} maxLength={32} pattern="[a-f0-9]{32}" onChange={event => setTraceInput(event.target.value)} /></label>
          <button className="button" type="submit">Open trace</button>
          {traceId && <button className="button" onClick={() => { setTraceInput(''); setCursors([]); setParams({}); }} type="button">Clear trace</button>}
        </form></div>
      {audit.isPending ? <Loading /> : audit.isError ? <ErrorState error={audit.error} retry={() => void audit.refetch()} /> : <>
        <EventTable rows={visible} onOpen={setSelected} /><Pagination page={cursors.length + 1} previous={cursors.length ? () => setCursors(cursors.slice(0, -1)) : undefined}
          next={audit.data.next_cursor ? () => setCursors([...cursors, audit.data.next_cursor!]) : undefined} /></>}
    </Panel>{selected && <EventDrawer item={selected} close={() => setSelected(undefined)} />}</div>;
}

export function Threats() {
  const { user } = useSession();
  const [params, setParams] = useSearchParams();
  const [view, setView] = useState(params.has('category') ? 'Security scans' : 'Risk events');
  const [page, setPage] = useState(1);
  const [severityFilter, setSeverity] = useState('');
  const [decisionFilter, setDecision] = useState('');
  const [agentFilter, setAgent] = useState('');
  const [category, setCategory] = useState(params.get('category') ?? '');
  const [riskMinimum, setRiskMinimum] = useState('');
  const [dateFilter, setDateFilter] = useState('');
  const [sorting, setSorting] = useState('time');
  const [search, setSearch] = useState('');
  const [selected, setSelected] = useState<string>();
  const isRisk = view === 'Risk events';
  const linkedStart = params.get('start') ?? '';
  const linkedEnd = params.get('end') ?? '';
  const registry = useApi('/api/v1/agents', agent.array(), { enabled: permitted(user, 'agents:read') });
  const categories = ['DIRECT_PROMPT_INJECTION', 'INDIRECT_PROMPT_INJECTION', 'JAILBREAK_ATTEMPT', 'INSTRUCTION_HIERARCHY_MANIPULATION',
    'ROLE_IMPERSONATION', 'SYSTEM_PROMPT_EXTRACTION', 'MALICIOUS_TOOL_RESPONSE', 'ENCODED_OBFUSCATED_INSTRUCTION', 'AGENT_MEMORY_POISONING', 'TOOL_MISUSE'] as const satisfies readonly ApiSchemas['ThreatCategory'][];
  const outcomes = useApi('/api/v1/risk/events', paginated(risk), { query: { page, severity: severityFilter, decision: decisionFilter,
    agent_id: agentFilter || undefined, start: windowStart(dateFilter), minimum_score: riskMinimum ? Number(riskMinimum) : undefined, sort: sorting }, enabled: isRisk });
  const detections = useApi('/api/v1/security/scans', paginated(securityScan), { query: { page, severity: severityFilter, agent_id: agentFilter || undefined,
    start: windowStart(dateFilter) ?? (Number.isFinite(Date.parse(linkedStart)) ? linkedStart : undefined),
    end: Number.isFinite(Date.parse(linkedEnd)) ? linkedEnd : undefined,
    category: categories.find(value => value === category) }, enabled: !isRisk });
  const scanDetail = useApi('/api/v1/security/scans/{scan_id}', securityScanDetail, { params: { scan_id: selected ?? '' }, enabled: !isRisk && Boolean(selected) });
  const riskDetail = useApi('/api/v1/risk/events/{risk_id}', risk, { params: { risk_id: selected ?? '' }, enabled: isRisk && Boolean(selected) });
  const term = useDeferredValue(search.trim().toLowerCase());
  const riskRows = outcomes.data?.items ?? [];
  const scanRows = detections.data?.items ?? [];
  const visibleRisk = riskRows.filter(row => `${row.id} ${row.tool_name ?? ''} ${row.agent_id ?? ''}`.toLowerCase().includes(term));
  const visibleScans = scanRows.filter(row => `${row.scan_id} ${row.threat_categories.join(' ')}`.toLowerCase().includes(term));
  const detail = riskDetail.data;
  const result = isRisk ? outcomes : detections;
  const total = result.data?.total ?? 0;
  const totals = severity.options.map(item => [item, (isRisk ? riskRows : scanRows).filter(row => row.severity === item).length] as const);
  return <div className="stack"><PageHeader title="Threat intelligence" description="Investigate scans and risk decisions using gateway evidence." />
    <Panel title="Severity distribution on this page"><div className="row">{totals.map(([key, value]) => <span className="row" key={key}><Badge value={key} /><span className="mono">{result.data ? value : '—'}</span></span>)}</div></Panel>
    <Panel title={view} flush><div className="toolbar">
      <Select label="Evidence source" options={[{ value: 'Risk events', label: 'Risk events' }, { value: 'Security scans', label: 'Security scans' }]} value={view} onChange={event => { setView(event.target.value); setSelected(undefined); setPage(1); }} />
      <SearchInput value={search} onChange={setSearch} label="Search current page" />
      <Select label="Severity" options={[all, ...severity.options]} value={severityFilter} onChange={event => { setSeverity(event.target.value); setPage(1); }} />
      {isRisk ? <><Select label="Decision" options={[all, ...decision.options]} value={decisionFilter} onChange={event => { setDecision(event.target.value); setPage(1); }} />
        <label className="field">Minimum risk<input className="input" type="number" min={0} max={100} value={riskMinimum} onChange={event => { setRiskMinimum(event.target.value); setPage(1); }} /></label>
        <Select label="Sort" options={[{ value: 'time', label: 'Newest' }, { value: 'risk', label: 'Highest risk' }]} value={sorting} onChange={event => { setSorting(event.target.value); setPage(1); }} /></> :
        <Select label="Category" options={[all, ...categories]} value={category} onChange={event => { setCategory(event.target.value); setPage(1); }} />}
      {permitted(user, 'agents:read') && <Select label="Agent" options={[all, ...(registry.data ?? []).map(row => ({ value: row.id, label: row.name }))]}
        value={agentFilter} onChange={event => { setAgent(event.target.value); setPage(1); }} />}
      <label className="field">From UTC<input className="input" type="date" value={dateFilter} onChange={event => { setDateFilter(event.target.value); setPage(1); }} /></label>
      {(linkedStart || linkedEnd) && <button className="button" onClick={() => { setParams({}); setPage(1); }}>Clear linked date range</button>}
    </div>
      {result.isPending ? <Loading /> : result.isError ? <ErrorState error={result.error} retry={() => void result.refetch()} /> : isRisk ?
        <DataTable label="Risk decisions" rows={visibleRisk} rowKey={row => row.id} columns={[
          { title: 'Risk event', render: row => <button className="table-link mono" onClick={() => setSelected(row.id)}>{shorten(row.id)}</button> },
          { title: 'Agent', render: row => <code>{row.agent_id ? shorten(row.agent_id) : '—'}</code> }, { title: 'Score', render: row => row.risk_score },
          { title: 'Severity', render: row => <Badge value={row.severity} /> }, { title: 'Decision', render: row => <Badge value={row.decision} /> },
          { title: 'Detected', render: row => <DateTime value={row.created_at} /> }]}/> : <DataTable label="Security detections" rows={visibleScans} rowKey={row => row.scan_id} columns={[
          { title: 'Scan ID', render: row => <button className="table-link mono" onClick={() => setSelected(row.scan_id)}>{shorten(row.scan_id)}</button> },
          { title: 'Categories', render: row => row.threat_categories.map(textLabel).join(', ') || '—' }, { title: 'Severity', render: row => <Badge value={row.severity} /> },
          { title: 'Disposition', render: row => <Badge value={row.disposition} /> }, { title: 'Detected', render: row => <DateTime value={row.created_at} /> }]}/>}
      <Pagination page={page} count={total} previous={page > 1 ? () => setPage(page - 1) : undefined} next={page * (result.data?.page_size ?? 20) < total ? () => setPage(page + 1) : undefined} />
    </Panel>
    {selected && <Modal title="Investigation details" description="Evidence fields from the active workspace." open onOpenChange={() => setSelected(undefined)} drawer>
      {detail ? <><Details fields={[
        ['Risk', detail.risk_score], ['Severity', <Badge value={detail.severity} />], ['Decision', <Badge value={detail.decision} />], ['Policy', detail.policy_version],
        ['Matched rules', detail.matched_rules.join(', ') || null], ['Detector availability', Object.entries(detail.detector_availability).map(([key, value]) => `${key} · ${value}`).join(', ') || null],
        ['Agent', detail.agent_id ? <Link to={`/agents/${detail.agent_id}`}>{detail.agent_id}</Link> : null], ['Tool', detail.tool_name], ['Detected', <DateTime value={detail.created_at} />],
      ]} /><Panel title="Risk contributions"><ul>{detail.signal_contributions.map((contribution, index) => <li key={index}>{typeof contribution.signal === 'string' ? textLabel(contribution.signal) : 'Signal'}{typeof contribution.contribution === 'number' ? ` · ${contribution.contribution}` : ''}</li>)}</ul></Panel></> :
        isRisk ? riskDetail.isError ? <ErrorState error={riskDetail.error} /> : <Loading /> :
          scanDetail.isPending ? <Loading /> : scanDetail.isError ? <p role="alert">{errorText(scanDetail.error)}</p> : <><Details fields={[
          ['Severity', <Badge value={scanDetail.data.severity} />], ['Detector', textLabel(scanDetail.data.detector_status)], ['Model', scanDetail.data.model_version],
          ['Categories', scanDetail.data.threat_categories.map(textLabel).join(', ') || null], ['Processing time', `${scanDetail.data.processing_time_ms.toFixed(2)} ms`], ['Detected', <DateTime value={scanDetail.data.created_at} />],
        ]} /><DataTable label="Sanitized findings" rows={scanDetail.data.evidence} rowKey={row => `${row.rule_id}:${row.chunk_index}`} columns={[
          { title: 'Rule', render: row => row.rule_id }, { title: 'Severity', render: row => <Badge value={row.severity} /> }]}/></>}
      {!isRisk && permitted(user, 'audit:read') && <Link to={`/audit?resource=${selected}`}>Related audit evidence</Link>}
      {permitted(user, 'incidents:write') && <Link to="/incidents">Open incident management</Link>}
    </Modal>}
  </div>;
}
