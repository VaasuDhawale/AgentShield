import { useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import type { z } from 'zod';
import { permitted } from '../app/navigation';
import { useApi, useSession, useTenantRequest } from '../app/session';
import { Badge, Confirm, DataTable, DateTime, EmptyState, ErrorState, Loading, Metric, PageHeader, Pagination, Panel, Select, textLabel } from '../components/ui';
import { agent, alertSettings, assessment, baseline, id, intelligenceMetrics, modelEvaluation, securityAlert, securityAlerts, severity, status } from '../services/contracts';
import { errorText } from '../services/http';

type Metrics = z.infer<typeof intelligenceMetrics>;
type Alert = z.infer<typeof securityAlert>;

function milliseconds(value: number | null) {
  return value === null ? 'No samples' : `${value.toLocaleString(undefined, { maximumFractionDigits: 1 })} ms`;
}

export function IntelligencePanels({ metrics }: { metrics: Metrics }) {
  const { user } = useSession();
  const scanLink = (category: string) => '/threats?' + new URLSearchParams({ category, start: metrics.start, end: metrics.end });
  return <>
    <div className="metrics">
      <Metric title="Monitored executions" value={metrics.monitored_executions} description="Recorded execution evaluations" />
      <Metric title="Allowed executions" value={metrics.allowed_executions} description="Allow decisions and approved dispatches" />
      <Metric title="Blocked executions" value={metrics.blocked_executions} description="Executions currently marked blocked" />
      <Metric title="Redacted executions" value={metrics.redacted_executions} description={`${metrics.redacted_dlp_scans} separate DLP scans recorded redactions`} />
      {metrics.reviewed_approvals !== null && <Metric title="Approval turnaround" value={milliseconds(metrics.mean_approval_turnaround_ms)}
        description={`${metrics.reviewed_approvals} human-reviewed approvals resolved in range`} />}
    </div>
    <div className="split equal">
      <Panel title="Threat categories" flush><DataTable label="Recorded scan categories" rows={metrics.threat_categories} rowKey={row => row.key} columns={[
        { title: 'Category', render: row => permitted(user, 'threats:read') ? <Link to={scanLink(row.key)}>{textLabel(row.key)}</Link> : textLabel(row.key) },
        { title: 'Scans', render: row => row.count },
      ]} /></Panel>
      <Panel title="Execution risk distribution" flush><DataTable label="Executions by risk score band" rows={metrics.risk_distribution} rowKey={row => row.key} columns={[
        { title: 'Risk score', render: row => row.key }, { title: 'Executions', render: row => row.count },
      ]} /></Panel>
      {metrics.agent_ranks && <Panel title="Agent risk rankings" flush><DataTable label="Agents ranked by mean execution risk" rows={metrics.agent_ranks} rowKey={row => row.key} columns={[
        { title: 'Agent', render: row => <Link to={`/agents/${row.key}`}><code>{row.key.slice(0, 12)}</code></Link> },
        { title: 'Mean risk', render: row => row.average_risk.toFixed(1) },
        { title: 'Executions', render: row => row.count }, { title: 'Blocked', render: row => row.blocked },
      ]} /></Panel>}
      {metrics.tools && <Panel title="Tool security statistics" flush><DataTable label="Tools ranked by execution count" rows={metrics.tools} rowKey={row => row.key} columns={[
        { title: 'Tool ID', render: row => <code title={row.key}>{row.key.slice(0, 12)}</code> },
        { title: 'Executions', render: row => row.count }, { title: 'Blocked', render: row => row.blocked },
        { title: 'Mean risk', render: row => row.average_risk.toFixed(1) },
      ]} /></Panel>}
      {metrics.triggered_policies && <Panel title="Most triggered policies" flush><DataTable label="Execution evaluations attributed to each policy"
        rows={metrics.triggered_policies} rowKey={row => row.key} columns={[
          { title: 'Policy ID', render: row => <Link to={`/policies?id=${row.key}`}><code>{row.key.slice(0, 12)}</code></Link> },
          { title: 'Evaluations', render: row => row.count },
        ]} /></Panel>}
      {metrics.policy_rule_matches && <Panel title="Most triggered policy rules" flush><DataTable label="Recorded risk evaluations matching each policy rule"
        rows={metrics.policy_rule_matches} rowKey={row => row.key} columns={[
          { title: 'Rule ID', render: row => <code>{row.key}</code> }, { title: 'Evaluations', render: row => row.count },
        ]} /></Panel>}
      {permitted(user, 'system:status:read') && <Readiness />}
    </div>
    <Panel title="Model evaluations">
      <DataTable label="Recorded model evaluations in the selected range" rows={metrics.model_evaluations} rowKey={row => row.id} columns={[
        { title: 'Model version', render: row => row.model_version },
        { title: 'Dataset digest', render: row => <code title={row.dataset_sha256}>{row.dataset_sha256.slice(0, 12)}</code> },
        { title: 'Samples', render: row => row.true_positive + row.false_positive + row.true_negative + row.false_negative },
        { title: 'Precision', render: row => row.precision === null ? 'Undefined' : row.precision.toLocaleString(undefined, { style: 'percent', maximumFractionDigits: 1 }) },
        { title: 'Recall', render: row => row.recall === null ? 'Undefined' : row.recall.toLocaleString(undefined, { style: 'percent', maximumFractionDigits: 1 }) },
        { title: 'False-positive rate', render: row => row.false_positive_rate === null ? 'Undefined' : row.false_positive_rate.toLocaleString(undefined, { style: 'percent', maximumFractionDigits: 1 }) },
      ]} />
      {permitted(user, 'tenant:write') && <EvaluationForm />}
    </Panel>
  </>;
}

function Readiness() {
  const readiness = useApi('/health/ready', status, { interval: 30_000, acceptStatus: 503 });
  return <Panel title="Current service health" actions={<Link className="button" to="/health">Open health checks</Link>}>
    {readiness.isPending ? <Loading /> : readiness.isError ? <ErrorState error={readiness.error} retry={() => void readiness.refetch()} /> :
      <div className="stack"><Badge value={readiness.data.status} dot />
        <DataTable label="Live dependency checks" rows={Object.entries(readiness.data.dependencies)} rowKey={row => row[0]} columns={[
          { title: 'Dependency', render: row => row[0] }, { title: 'Health', render: row => <Badge value={row[1].status} dot /> },
        ]} /></div>}
  </Panel>;
}

function EvaluationForm() {
  const request = useTenantRequest();
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    setBusy(true); setMessage('');
    try {
      await request('post', '/api/v1/intelligence/model-evaluations', modelEvaluation, { body: {
        model_version: String(data.get('version')), dataset_sha256: String(data.get('digest')),
        true_positive: Number(data.get('tp')), false_positive: Number(data.get('fp')),
        true_negative: Number(data.get('tn')), false_negative: Number(data.get('fn')),
      } });
      form.reset();
      setMessage('Evaluation recorded.');
    } catch (failure) { setMessage(errorText(failure)); } finally { setBusy(false); }
  }
  return <details><summary>Record a measured evaluation</summary>
    <form className="stack" onSubmit={event => void submit(event)}>
      <p className="small muted">Enter measured counts from a labeled dataset and its SHA-256 digest.</p>
      <label className="field">Model version<input className="input" name="version" required maxLength={120} /></label>
      <label className="field">Dataset SHA-256<input className="input mono" name="digest" required pattern="[0-9a-f]{64}" maxLength={64} /></label>
      <div className="toolbar">{[['True positives', 'tp'], ['False positives', 'fp'], ['True negatives', 'tn'], ['False negatives', 'fn']].map(([label, key]) =>
        <label key={key} className="field">{label}<input className="input" type="number" required name={key} min={0} max={1_000_000} step={1} /></label>)}</div>
      <div><button className="button primary" disabled={busy}>{busy ? 'Recording…' : 'Record evaluation'}</button></div>
      {message && <p className="notice" role="status">{message}</p>}
    </form></details>;
}

export function BehaviorIntelligence() {
  const { user } = useSession();
  const request = useTenantRequest();
  const registry = useApi('/api/v1/agents', agent.array(), {});
  const [input, setInput] = useState('');
  const [agentId, selectAgent] = useState('');
  const [pending, setPending] = useState('');
  const [error, setError] = useState('');
  const params = { agent_id: agentId };
  const trained = useApi('/api/v1/intelligence/agents/{agent_id}/baseline', baseline.nullable(), { params, enabled: !!agentId });
  const assessed = useApi('/api/v1/intelligence/agents/{agent_id}/assessment', assessment.nullable(), { params, enabled: !!agentId });
  async function run(action: 'train' | 'assess') {
    setPending(action); setError('');
    try {
      if (action === 'train') await request('post', '/api/v1/intelligence/agents/{agent_id}/baseline', baseline, { params });
      else await request('post', '/api/v1/intelligence/agents/{agent_id}/assessment', assessment, { params });
    } catch (failure) { setError(errorText(failure)); } finally { setPending(''); }
  }
  return <Panel title="Agent behavior baselines">
    <form className="toolbar" onSubmit={event => {
      event.preventDefault(); const value = id.safeParse(input.trim());
      if (value.success) { setError(''); selectAgent(value.data); } else setError('Enter a valid agent ID.');
    }}>
      <label className="field">Agent ID<input className="input mono" list="behavior-agents" value={input} required
        onChange={event => setInput(event.target.value)} disabled={!!pending} /></label>
      <datalist id="behavior-agents">{registry.data?.map(row => <option key={row.id} value={row.id}>{row.name}</option>)}</datalist>
      <button className="button" disabled={!!pending}>Load baseline</button>
    </form>
    {error && <p className="notice" role="alert">{error}</p>}
    {agentId && (trained.isPending ? <Loading /> : trained.isError ? <ErrorState error={trained.error} /> : <div className="stack">
      {trained.data ? <>
        <p className="small muted">Version {trained.data.version} · Algorithm {trained.data.algorithm_version} · {trained.data.execution_count} training executions</p>
        <p className="row small muted"><DateTime value={trained.data.start} /> through <DateTime value={trained.data.end} /></p>
        <DataTable label="Baseline signal coverage" rows={Object.entries(trained.data.statistics)} rowKey={row => row[0]} columns={[
          { title: 'Signal', render: row => textLabel(row[0]) }, { title: 'Training samples', render: row => row[1].samples },
          { title: 'Coverage', render: row => row[1].samples < 20 ? 'Insufficient baseline' : 'Ready' },
        ]} />
      </> : <EmptyState title="No baseline trained" detail="Training uses up to 30 days of recorded executions and reserves the last complete UTC hour for assessment." />}
      {permitted(user, 'incidents:write') && <div className="row">
        <button className="button" disabled={!!pending} onClick={() => void run('train')}>{pending === 'train' ? 'Training…' : 'Train baseline version'}</button>
        {trained.data && <button className="button primary" disabled={!!pending} onClick={() => void run('assess')}>{pending === 'assess' ? 'Assessing…' : 'Assess last complete hour'}</button>}
      </div>}
      {assessed.isPending ? <Loading /> : assessed.isError ? <ErrorState error={assessed.error} /> : assessed.data && <>
        <p className="row small muted"><DateTime value={assessed.data.start} /> through <DateTime value={assessed.data.end} /></p>
        <DataTable label="Assessment observations" rows={assessed.data.observations} rowKey={row => row.signal} columns={[
          { title: 'Signal', render: row => textLabel(row.signal) }, { title: 'Status', render: row => textLabel(row.status) },
          { title: 'Samples', render: row => row.observation_samples },
          { title: 'Observed', render: row => row.observed ?? (row.unseen_patterns || '—') },
          { title: 'Upper bound', render: row => row.upper_bound ?? '—' },
        ]} /></>}
    </div>)}
  </Panel>;
}

export function Alerts() {
  const { user } = useSession();
  const request = useTenantRequest();
  const [page, setPage] = useState(1);
  const [level, setLevel] = useState('');
  const [acknowledged, setAcknowledged] = useState('open');
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');
  const selected = severity.safeParse(level);
  const [delivery, setDelivery] = useState<Alert>();
  const alerts = useApi('/api/v1/intelligence/alerts', securityAlerts, { query: {
    page, severity: selected.success ? selected.data : undefined, acknowledged: acknowledged === 'all' ? undefined : acknowledged === 'closed',
  }, interval: 15_000 });
  const canManage = permitted(user, 'incidents:write');
  const canDeliver = permitted(user, 'tenant:write') && permitted(user, 'approvals:action');
  async function acknowledge(row: Alert) {
    setBusy(row.id); setError('');
    try { await request('post', '/api/v1/intelligence/alerts/{alert_id}/acknowledge', securityAlert, { params: { alert_id: row.id } }); }
    catch (failure) { setError(errorText(failure)); } finally { setBusy(''); }
  }
  return <div className="stack">
    <PageHeader title="Security alerts" description="Review grouped security detections, policy violations, and behavioral deviations." />
    <Panel title="Alert queue" flush>
      <div className="toolbar">
        <Select label="Severity" value={level} options={[{ value: '', label: 'All severities' }, ...severity.options]}
          onChange={event => { setLevel(event.target.value); setPage(1); }} />
        <Select label="Acknowledgment" value={acknowledged} options={[
          { value: 'open', label: 'Unacknowledged' }, { value: 'closed', label: 'Acknowledged' }, { value: 'all', label: 'All alerts' },
        ]} onChange={event => { setAcknowledged(event.target.value); setPage(1); }} />
      </div>
      {error && <p className="notice" role="alert">{error}</p>}
      {alerts.isPending ? <Loading /> : alerts.isError ? <ErrorState error={alerts.error} retry={() => void alerts.refetch()} /> : <>
        <DataTable label="Workspace security alerts" rows={alerts.data.items} rowKey={row => row.id} columns={[
          { title: 'Type', render: row => textLabel(row.event_type) }, { title: 'Severity', render: row => <Badge value={row.severity} /> },
          { title: 'Occurrences', render: row => row.count },
          { title: 'Latest evidence', render: row => <Link to={`/audit?event=${row.last_event_id}`}><DateTime value={row.last_event_at} /></Link> },
          { title: 'Acknowledgment', render: row => row.acknowledged_at ? <DateTime value={row.acknowledged_at} /> : canManage ?
            <button className="button" disabled={!!busy} onClick={() => void acknowledge(row)}>{busy === row.id ? 'Saving…' : 'Acknowledge'}</button> : 'Unacknowledged' },
          { title: 'Incident', render: row => canManage && ['EXECUTION_EVALUATED_DENY', 'EXECUTION_BLOCKED_ON_REVALIDATION'].includes(row.event_type) ?
            <Link to={`/incidents?from=${row.last_event_id}`}>Create incident</Link> : '—' },
          ...(alerts.data.webhook_available ? [{ title: 'Webhook', render: (row: Alert) => row.webhook_status ?
            textLabel(row.webhook_status) : canDeliver ? <button className="button" onClick={() => setDelivery(row)}>Review delivery</button> : 'Pending approval' }] : []),
        ]} />
        <Pagination page={page} previous={page > 1 ? () => setPage(page - 1) : undefined}
          next={alerts.data.has_more && page < 100 ? () => setPage(page + 1) : undefined} />
      </>}
    </Panel>
    <AlertConfiguration />
    {delivery && <Confirm title="Approve webhook delivery"
      detail="Send this alert’s ID, event type, severity, and occurrence count to the workspace’s configured HTTPS endpoint."
      action="Approve and send" close={() => setDelivery(undefined)} onConfirm={async () => {
        const result = await request('post', '/api/v1/intelligence/alerts/{alert_id}/deliver', securityAlert,
          { params: { alert_id: delivery.id }, body: { confirm: true } });
        if (result.webhook_status === 'UNCONFIRMED') setError('The receiver did not confirm delivery. No automatic retry was scheduled.');
      }} />}
  </div>;
}

function AlertConfiguration() {
  const { user } = useSession();
  const request = useTenantRequest();
  const current = useApi('/api/v1/intelligence/alert-settings', alertSettings, {});
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const canWrite = permitted(user, 'tenant:write');
  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const payload = alertSettings.safeParse({ minimum_severity: form.get('severity'), group_minutes: Number(form.get('minutes')) });
    if (!payload.success) { setMessage('Choose a severity and a window of 1–1440 minutes.'); return; }
    setBusy(true); setMessage('');
    try {
      await request('put', '/api/v1/intelligence/alert-settings', alertSettings, { body: payload.data });
      setMessage('Alert settings saved.');
    } catch (failure) { setMessage(errorText(failure)); } finally { setBusy(false); }
  }
  return <Panel title="Alert settings">
    {current.isPending ? <Loading /> : current.isError ? <ErrorState error={current.error} /> :
      canWrite ? <form key={`${current.data.minimum_severity}/${current.data.group_minutes}`} className="toolbar" onSubmit={event => void save(event)}>
        <Select label="Minimum severity" name="severity" defaultValue={current.data.minimum_severity} options={severity.options} />
        <label className="field">Grouping window in minutes<input className="input" type="number" name="minutes" required min={1} max={1440}
          defaultValue={current.data.group_minutes} /></label>
        <button className="button primary" disabled={busy}>{busy ? 'Saving…' : 'Save alert settings'}</button>
      </form> : <p>Minimum severity {textLabel(current.data.minimum_severity)} · {current.data.group_minutes} minute grouping window</p>}
    {message && <p className="notice" role="status">{message}</p>}
  </Panel>;
}
