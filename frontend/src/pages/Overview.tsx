import { Activity, Bot, ClipboardCheck, Gauge, Radio, ShieldAlert, ShieldOff } from 'lucide-react';
import { lazy, Suspense, useCallback, useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import type { z } from 'zod';
import { permitted } from '../app/navigation';
import { useApi, useSession } from '../app/session';
import type { ChartTheme } from '../components/Chart';
import { Badge, DataTable, DateTime, EmptyState, ErrorState, Loading, Metric, PageHeader, Panel, Select, textLabel } from '../components/ui';
import { useReportDownload } from '../hooks/useReportDownload';
import { agent, approval, consoleMetrics, events, incident, integration, intelligenceMetrics, paginated, severity } from '../services/contracts';
import { BehaviorIntelligence, IntelligencePanels } from './SecurityIntelligence';

const Chart = lazy(() => import('../components/Chart'));
const windows = [{ value: '24', label: 'Last 24 hours' }, { value: '168', label: 'Last 7 days' }, { value: '720', label: 'Last 30 days' }];
type Metrics = z.infer<typeof consoleMetrics>;

function MetricCharts({ metrics }: { metrics: Metrics }) {
  const navigate = useNavigate();
  const dates = metrics.detections_by_day;
  const distribution = useMemo(() => severity.options.map(name => ({ name, value: metrics.detections_by_severity[name] ?? 0 }))
    .filter(row => row.value > 0), [metrics.detections_by_severity]);
  const trend = useCallback(({ text, grid }: ChartTheme) => ({
    grid: { left: 42, right: 22, top: 38, bottom: 38 },
    legend: { data: ['Detections'], textStyle: { color: text } }, tooltip: { trigger: 'axis', renderMode: 'richText' },
    xAxis: { type: 'category', data: dates.map(row => row.day), axisLabel: { color: text } },
    yAxis: { type: 'value', minInterval: 1, axisLabel: { color: text }, splitLine: { lineStyle: { color: grid } } },
    series: [{ name: 'Detections', type: 'line', data: dates.map(row => row.count), showSymbol: true, areaStyle: { opacity: .12 } }],
  }), [dates]);
  const segments = useCallback(({ text }: ChartTheme) => ({
    legend: { bottom: 0, textStyle: { color: text } },
    series: [{ type: 'pie', radius: ['51%', '73%'], center: ['50%', '44%'], label: { show: false }, data: distribution }],
  }), [distribution]);
  const dayLink = (day: string) => {
    const dayStart = Date.parse(day + 'T00:00:00Z');
    return '/audit?' + new URLSearchParams({ detections: 'true',
      start: new Date(Math.max(dayStart, Date.parse(metrics.start))).toISOString(),
      end: new Date(Math.min(dayStart + 86_400_000, Date.parse(metrics.end))).toISOString(),
    });
  };
  const severityLink = (name: string) => '/audit?' + new URLSearchParams({ severity: name, detections: 'true', start: metrics.start, end: metrics.end });
  const selectDay = (day: string) => navigate(dayLink(day));
  const selectSeverity = (name: string) => navigate(severityLink(name));

  return <div className="overview-analysis">
    <Panel title="Recorded risk" actions={<span className="small muted">Mean execution risk</span>}>
      {metrics.average_risk_score === null ? <EmptyState title="No risk score in range" detail="A score appears once the selected range includes recorded executions." /> :
        <div className="risk-gauge"><strong>{metrics.average_risk_score.toFixed(1)}</strong>
          <meter min={0} max={100} value={metrics.average_risk_score} aria-label="Mean execution risk score out of 100" />
          <p className="small muted">{metrics.monitored_executions} executions in this window</p></div>}
    </Panel>
    <Panel title="Threat activity" actions={<span className="small muted">UTC dates</span>}>
      {dates.length ? <><Suspense fallback={<Loading />}><Chart label="Threat detections by UTC date" config={trend} onSelect={selectDay} /></Suspense>
        <details><summary className="small">View detection counts</summary><DataTable label="Detections by date" rows={dates} rowKey={row => row.day} columns={[
          { title: 'UTC date', render: row => <Link to={dayLink(row.day)}>{row.day}</Link> }, { title: 'Detections', render: row => row.count },
        ]} /></details></> : <EmptyState title="No detections in range" detail="The gateway recorded no detections in the selected window." />}
    </Panel>
    <Panel title="Threat severity" actions={<span className="small muted">Tenant detections</span>}>
      {distribution.length ? <><Suspense fallback={<Loading />}><Chart label="Detected threats by severity" config={segments} onSelect={selectSeverity} /></Suspense>
        <details><summary className="small">View severity counts</summary><DataTable label="Detections by severity" rows={distribution} rowKey={row => row.name} columns={[
          { title: 'Severity', render: row => <Link to={severityLink(row.name)}>{textLabel(row.name)}</Link> }, { title: 'Detections', render: row => row.value },
        ]} /></details></> : <EmptyState title="No severity distribution" detail="Severity counts appear when the gateway records detections." />}
    </Panel>
  </div>;
}

function Decisions({ metrics }: { metrics: Metrics }) {
  return <div className="split equal">
    <Panel title="Execution decisions" flush><DataTable label="Decision counts over the selected window" rows={Object.entries(metrics.execution_decisions)} rowKey={row => row[0]} columns={[
      { title: 'Decision', render: row => <Badge value={row[0]} /> }, { title: 'Executions', render: row => row[1] },
    ]} /></Panel>
    <Panel title="Detection sources" flush><DataTable label="Sources of detected threats" rows={Object.entries(metrics.detections_by_source)} rowKey={row => row[0]} columns={[
      { title: 'Event type', render: row => textLabel(row[0]) }, { title: 'Records', render: row => row[1] },
    ]} /></Panel>
    <Panel title="Policy enforcement"><p className="small muted">{metrics.policy_versions} policy versions recorded across executions in this window.</p></Panel>
    <Panel title="Detection latency"><p className="small muted">{metrics.mean_scan_latency_ms === null
      ? 'There are no recorded scanner durations in this window.'
      : 'Mean scanner latency: ' + metrics.mean_scan_latency_ms.toFixed(1) + ' ms'}</p></Panel>
  </div>;
}

export default function Overview() {
  const [hours, setHours] = useState('24');
  const { user } = useSession();
  const canAudit = permitted(user, 'audit:read');
  const canApprove = permitted(user, 'approvals:read');
  const canIncidents = permitted(user, 'incidents:read');
  const aggregate = useApi('/api/v1/console/overview', consoleMetrics, { query: { hours: Number(hours) }, enabled: canAudit, interval: 30_000 });
  const activity = useApi('/api/v1/events', events, { query: { limit: 8, newest: true }, enabled: canAudit, interval: 30_000 });
  const agents = useApi('/api/v1/agents', agent.array(), { enabled: permitted(user, 'agents:read') });
  const approvals = useApi('/api/v1/approvals', paginated(approval), { query: { status: 'PENDING', page_size: 5 }, enabled: canApprove, interval: 30_000 });
  const mcps = useApi('/api/v1/mcp/integrations', integration.array(), { enabled: permitted(user, 'policies:read') });
  const incidents = useApi('/api/v1/incidents', paginated(incident), { query: { page_size: 5 }, enabled: canIncidents });
  const metrics = aggregate.data;

  return <div className="stack"><PageHeader title="Security overview" description="Security activity and outstanding decisions for this workspace." actions={<>
    <Select label="Activity range" value={hours} onChange={event => setHours(event.target.value)} options={windows} />
    {canAudit && <Link className="button primary" to="/live"><Radio size={16} />Live activity</Link>}</>} />
    {!canAudit ? <Panel title="Workspace metrics"><EmptyState title="Audit access required" detail="Tenant-wide security metrics require permission to read audit evidence." /></Panel> :
      aggregate.isPending ? <Loading /> : aggregate.isError ? <ErrorState error={aggregate.error} retry={() => void aggregate.refetch()} /> : metrics && <>
        <div className="spread small muted"><span>Last updated <DateTime value={metrics.end} /></span><Badge value="CONNECTED" dot /></div>
        <div className="metrics">
          <Metric title="Active AI agents" value={metrics.active_agents} description={metrics.active_agents === null ? 'Agent read access required' : 'Current workspace registry'} icon={<Bot size={17} />} />
          <Metric title="Monitored executions" value={metrics.monitored_executions} description="Recorded in this window" icon={<Activity size={17} />} />
          <Metric title="Detected threats" value={metrics.detections} description="Security detection events" icon={<ShieldAlert size={17} />} />
          <Metric title="Blocked actions" value={metrics.blocked_executions} description="Executions with blocked status" icon={<ShieldOff size={17} />} />
          <Metric title="Pending approvals" value={metrics.pending_approvals} description={metrics.pending_approvals === null ? 'Approval read access required' : 'Current unexpired requests'} icon={<ClipboardCheck size={17} />} />
          <Metric title="Average risk score" value={metrics.average_risk_score?.toFixed(1)} description="Recorded execution risk" icon={<Gauge size={17} />} />
        </div><MetricCharts metrics={metrics} />
      </>}
    <div className="split">
      <Panel title="Recent security activity" flush actions={canAudit ? <Link className="button" to="/live">Open feed</Link> : undefined}>
        {!canAudit ? <EmptyState title="Audit access required" detail="The live feed uses your workspace audit permissions." /> : activity.isPending ? <Loading /> : activity.isError ? <ErrorState error={activity.error} /> :
          <DataTable label="Latest security events" rows={activity.data.items} rowKey={row => row.event_id} columns={[
            { title: 'Event', render: row => <Link to={'/audit?trace=' + row.trace_id}>{textLabel(row.event_type)}</Link> }, { title: 'Severity', render: row => <Badge value={row.severity} /> },
            { title: 'Decision', render: row => <Badge value={row.decision} /> }, { title: 'Received', render: row => <DateTime value={row.timestamp} /> },
          ]} />}
      </Panel>
      <Panel title="Approval queue" flush actions={canApprove ? <Link className="button" to="/approvals">Review queue</Link> : undefined}>
        {!canApprove ? <EmptyState title="Approval access required" detail="Your workspace role cannot review the approval queue." /> :
          approvals.isPending ? <Loading /> : approvals.isError ? <ErrorState error={approvals.error} /> : <DataTable label="Pending approvals" rows={approvals.data.items} rowKey={row => row.id} columns={[
            { title: 'Request', render: row => <Link to={'/approvals?id=' + row.id} className="mono">{row.id.slice(0, 12)}</Link> }, { title: 'Risk', render: row => row.risk_score },
            { title: 'Expires', render: row => <DateTime value={row.expires_at} /> },
          ]} />}
      </Panel>
    </div>
    <div className="split equal">
      <Panel title="High-risk agents" flush>{agents.isError ? <ErrorState error={agents.error} /> : <DataTable label="High-risk registered agents on the first registry page" rows={agents.data?.filter(item => item.risk === 'HIGH' || item.risk === 'CRITICAL') ?? []} rowKey={row => row.id} columns={[
        { title: 'Agent', render: row => <Link to={'/agents/' + row.id}>{row.name}</Link> }, { title: 'Risk', render: row => <Badge value={row.risk} /> }, { title: 'Last heartbeat', render: row => <DateTime value={row.last_heartbeat_at} /> },
      ]} />}</Panel>
      <Panel title="MCP integration health" flush>{mcps.isError ? <ErrorState error={mcps.error} /> : <DataTable label="MCP integration health" rows={mcps.data ?? []} rowKey={row => row.id} columns={[
        { title: 'Integration', render: row => <Link to={'/mcp/' + row.id}>{row.name}</Link> }, { title: 'Health', render: row => <Badge value={row.health} dot /> }, { title: 'Checked', render: row => <DateTime value={row.checked_at} /> },
      ]} />}</Panel>
    </div>
    {metrics && <Decisions metrics={metrics} />}
    {canIncidents && <Panel title="Recent incidents" flush actions={<Link className="button" to="/incidents">Open incidents</Link>}>
      {incidents.isPending ? <Loading /> : incidents.isError ? <ErrorState error={incidents.error} /> : <DataTable label="Recent incidents" rows={incidents.data.items} rowKey={row => row.id} columns={[
        { title: 'Incident', render: row => <Link to={'/incidents?id=' + row.id}>{row.title}</Link> }, { title: 'Severity', render: row => <Badge value={row.severity} /> },
        { title: 'Status', render: row => <Badge value={row.status} /> }, { title: 'Created', render: row => <DateTime value={row.created_at} /> },
      ]} />}</Panel>}
  </div>;
}

export function Analytics() {
  const { user } = useSession();
  const [hours, setHours] = useState('24');
  const report = useReportDownload();
  const metrics = useApi('/api/v1/intelligence/analytics', intelligenceMetrics, { query: { hours: Number(hours) } });
  return <div className="stack"><PageHeader title="Security analytics" description="Tenant-wide execution and detection aggregates."
    actions={<div className="toolbar"><Select label="Date range" value={hours} onChange={event => setHours(event.target.value)} options={windows} />
      {permitted(user, 'audit:export') && (['csv', 'json'] as const).map(format =>
        <button key={format} className="button" disabled={report.downloading} onClick={() => void report.download(
          '/api/v1/intelligence/analytics/export', { query: { hours: Number(hours), format } }, 'security-analytics', format,
        )}>Export {format.toUpperCase()}</button>)}</div>} />
    {report.error && <p className="notice" role="alert">{report.error}</p>}
    {metrics.isError ? <ErrorState error={metrics.error} retry={() => void metrics.refetch()} /> : metrics.isPending ? <Loading /> : <>
      <div className="row small muted"><DateTime value={metrics.data.start} /><span>through</span><DateTime value={metrics.data.end} /></div>
      <MetricCharts metrics={metrics.data} /><Decisions metrics={metrics.data} /><IntelligencePanels metrics={metrics.data} />
    </>}
    {permitted(user, 'agents:read') && <BehaviorIntelligence />}
  </div>;
}
