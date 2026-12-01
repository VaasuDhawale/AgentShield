import { ScanSearch, ShieldCheck } from 'lucide-react';
import { useEffect, useRef, useState, type FormEvent } from 'react';
import { z } from 'zod';
import { permitted } from '../app/navigation';
import { useApi, useSession, useTenantRequest } from '../app/session';
import { Badge, DataTable, DateTime, Details, EmptyState, ErrorState, Loading, Modal, PageHeader, Pagination, Panel, Select, textLabel } from '../components/ui';
import { classification, dlpAction, dlpEvent, dlpResult, paginated, redaction, securityScanDetail, simulation } from '../services/contracts';
import { combineAbortSignals, errorText } from '../services/http';

const example = 'Synthetic contact: analyst@example.invalid';
const contentSchema = z.string().min(1).max(200_000).refine(value => !value.includes('\0'));
const modes = [{ value: 'prompt', label: 'Prompt injection detection' }, { value: 'jailbreak', label: 'Jailbreak detection' },
  { value: 'dlp', label: 'Sensitive data detection' }, { value: 'risk', label: 'Risk analysis' }, { value: 'policy', label: 'Policy simulation' }];
type Findings = { kind: 'scan'; result: z.infer<typeof securityScanDetail> } | { kind: 'dlp'; result: z.infer<typeof dlpResult> } |
  { kind: 'simulation'; result: z.infer<typeof simulation> };

export function Playground() {
  const { user } = useSession();
  const request = useTenantRequest();
  const [mode, setMode] = useState('prompt');
  const [content, setContent] = useState('');
  const [sensitivity, setSensitivity] = useState('PUBLIC');
  const [signal, setSignal] = useState('');
  const [result, setResult] = useState<Findings>();
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState(false);
  const active = useRef<AbortController>();
  useEffect(() => () => active.current?.abort(), []);
  const simulate = mode === 'risk' || mode === 'policy';
  const canAnalyze = !simulate || permitted(user, 'policies:read');
  async function analyze(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canAnalyze || active.current) return;
    setFailure(''); setResult(undefined);
    const check = contentSchema.safeParse(content);
    const score = signal ? Number(signal) : null;
    if (!simulate && !check.success) { setFailure('Enter up to 200,000 characters without null bytes.'); return; }
    if (simulate && score !== null && !z.number().min(0).max(1).safeParse(score).success) { setFailure('Signal confidence must be between zero and one.'); return; }
    const controller = new AbortController(); active.current = controller; setBusy(true);
    const abort = combineAbortSignals([controller.signal, AbortSignal.timeout(20_000)]);
    try {
      if (simulate) {
        const data = await request('post', '/api/v1/policies/simulate', simulation, { signal: abort,
          body: { signals: { data_classification: classification.parse(sensitivity), prompt_injection_score: score } } });
        if (!controller.signal.aborted) setResult({ kind: 'simulation', result: data });
      } else if (mode === 'dlp') {
        const data = await request('post', '/v1/dlp/scan', dlpResult, { signal: abort, body: { content, target_type: 'USER_PROMPT' } });
        if (!controller.signal.aborted) setResult({ kind: 'dlp', result: data });
      } else {
        const data = await request('post', '/api/v1/security/scan', securityScanDetail, { signal: abort, body: { content, source_type: 'USER_PROMPT' } });
        if (!controller.signal.aborted) setResult({ kind: 'scan', result: data });
      }
    } catch (error) { setFailure(controller.signal.aborted ? 'Request cancelled in this browser.' : errorText(error)); }
    finally { active.current = undefined; setBusy(false); }
  }
  return <div className="stack"><PageHeader title="Security playground" description="Inspect text or simulate policy decisions through the AgentShield gateway." />
    <div className="split equal"><Panel title="Analysis input"><form className="stack" onSubmit={event => void analyze(event)}>
      <Select label="Analysis mode" options={modes} value={mode} disabled={busy} onChange={event => { setMode(event.target.value); setResult(undefined); setFailure(''); }} />
      {simulate ? <><p className="small muted">Simulation evaluates the supplied signals against gateway policies without dispatching an action.</p>
        <Select label="Data classification" options={classification.options} value={sensitivity} onChange={event => setSensitivity(event.target.value)} />
        <label className="field">Injection confidence, optional<input className="input mono" type="number" min="0" max="1" step="0.01" value={signal} onChange={event => setSignal(event.target.value)} /></label></> : <>
        <label className="field">Text to inspect<textarea className="area mono" value={content} required maxLength={200_000} spellCheck={false} onChange={event => setContent(event.target.value)} /></label>
        <div className="spread small muted"><span>{content.length.toLocaleString()} / 200,000 characters</span><button className="button" type="button" disabled={busy} onClick={() => setContent(example)}>Use synthetic sample</button></div>
      </>}
      <div className="row"><button className="button primary" disabled={!canAnalyze || busy}><ScanSearch size={16} />{busy ? 'Analyzing…' : 'Analyze'}</button>
        {busy ? <button className="button" type="button" onClick={() => active.current?.abort()}>Cancel browser request</button> :
          <button className="button" type="button" onClick={() => { setContent(''); setResult(undefined); setFailure(''); }}>Clear</button>}</div>
      {!canAnalyze && <p className="notice">Policy simulation requires policy read access.</p>}
    </form></Panel><Panel title="Analysis result" actions={<ShieldCheck size={17} aria-hidden="true" />}>
      {busy ? <Loading /> : failure ? <p className="notice" role="alert">{failure}</p> : result?.kind === 'scan' ? <div className="stack">
        <Details fields={[
          ['Result', <Badge value={result.result.disposition} />], ['Severity', <Badge value={result.result.severity} />], ['Detector', textLabel(result.result.detector_status)],
          ['Duration', `${result.result.processing_time_ms.toFixed(2)} ms`], ['Classification', result.result.threat_categories.map(textLabel).join(', ') || 'None returned'],
        ]} />
        <DataTable label="Sanitized scan evidence" rows={result.result.evidence} rowKey={row => `${row.rule_id}:${row.chunk_index}`} columns={[
          { title: 'Rule', render: row => row.rule_id }, { title: 'Severity', render: row => <Badge value={row.severity} /> },
        ]} /><p className="small muted">Review suspicious results before allowing the content into an agent workflow.</p></div> : result?.kind === 'dlp' ? <div className="stack"><Details fields={[
          ['Status', <Badge value={result.result.status} />], ['Action', <Badge value={result.result.action_taken} />], ['Highest classification', result.result.highest_classification],
          ['Findings', result.result.finding_count], ['Duration', `${result.result.processing_time_ms.toFixed(2)} ms`],
        ]} /><DlpFindings findings={result.result.findings} /></div> : result?.kind === 'simulation' ? <Details fields={[
          ['Decision', <Badge value={result.result.decision} />], ['Risk score', result.result.risk.risk_score], ['Severity', <Badge value={result.result.risk.severity} />],
          ['Policy version', result.result.policy.policy_version], ['Matched rules', result.result.policy.matched_rules.join(', ') || null],
        ]} /> : <EmptyState title="No analysis submitted" detail="Select a mode and analyze to see the gateway’s response." />}
    </Panel></div>
  </div>;
}

function DlpFindings({ findings }: { findings: { entity_type: string; classification: string }[] }) {
  const categories = [...new Map(findings.map(row => [`${row.entity_type}:${row.classification}`, row])).values()];
  return <DataTable label="Detected entity categories" rows={categories} rowKey={row => `${row.entity_type}:${row.classification}`} columns={[
    { title: 'Entity', render: row => textLabel(row.entity_type) }, { title: 'Classification', render: row => <Badge value={row.classification} /> },
  ]} />;
}

const entityTypes = ['EMAIL_ADDRESS', 'PHONE_NUMBER', 'PERSON_NAME', 'PHYSICAL_ADDRESS', 'DATE_OF_BIRTH', 'US_SSN', 'US_ITIN', 'NATIONAL_ID',
  'PASSPORT_NUMBER', 'DRIVERS_LICENSE', 'CREDIT_CARD', 'IBAN', 'BANK_ACCOUNT', 'API_KEY', 'PRIVATE_KEY', 'DATABASE_CREDENTIAL',
  'CONNECTION_STRING', 'AUTHORIZATION_HEADER', 'AWS_ACCESS_KEY', 'AWS_SECRET_KEY', 'GITHUB_TOKEN', 'GENERIC_SECRET', 'CUSTOM_PATTERN'];
type DlpEvent = z.infer<typeof dlpEvent>;
export function Protection() {
  const request = useTenantRequest();
  const [page, setPage] = useState(1);
  const [entity, setEntity] = useState('');
  const [level, setLevel] = useState('');
  const [action, setAction] = useState('');
  const [selected, setSelected] = useState<DlpEvent>();
  const [preview, setPreview] = useState<string>();
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState(false);
  const all = { value: '', label: 'All' };
  const history = useApi('/v1/dlp/events', paginated(dlpEvent), { query: { page, entity_type: entity, classification: level } });
  async function showPreview() {
    setBusy(true); setPreview(undefined); setFailure('');
    try {
      const output = await request('post', '/v1/dlp/redact', redaction, { body: { content: example, target_type: 'USER_PROMPT' } });
      if (output.redacted_content.includes('analyst@example.invalid') || !output.finding_count) { setFailure('The gateway did not return a redacted preview for this sample.'); return; }
      setPreview(output.redacted_content);
    } catch (error) { setFailure(errorText(error)); } finally { setBusy(false); }
  }
  return <div className="stack"><PageHeader title="Data protection" description="Monitor sensitive data detected and handled by the gateway." />
    <Panel title="DLP events" flush><div className="toolbar"><Select label="Entity" value={entity} options={[all, ...entityTypes]} onChange={event => { setEntity(event.target.value); setPage(1); }} />
      <Select label="Classification" value={level} options={[all, ...classification.options]} onChange={event => { setLevel(event.target.value); setPage(1); }} />
      <Select label="Action on page" value={action} options={[all, ...dlpAction.options]} onChange={event => setAction(event.target.value)} /></div>
      {history.isPending ? <Loading /> : history.isError ? <ErrorState error={history.error} retry={() => void history.refetch()} /> : <>
        <DataTable label="Sensitive data events" rows={history.data.items.filter(row => !action || row.action_taken === action)} rowKey={row => row.event_id} columns={[
          { title: 'Entity', render: row => <button className="table-link" onClick={() => setSelected(row)}>{textLabel(row.entity_type)}</button> },
          { title: 'Classification', render: row => <Badge value={row.classification} /> }, { title: 'Action', render: row => <Badge value={row.action_taken} /> },
          { title: 'Target', render: row => textLabel(row.target_type) }, { title: 'Confidence', render: row => row.score.toFixed(2) },
          { title: 'Detected', render: row => <DateTime value={row.created_at} /> },
        ]} /><Pagination page={page} count={history.data.total} previous={page > 1 ? () => setPage(page - 1) : undefined} next={page * history.data.page_size < history.data.total ? () => setPage(page + 1) : undefined} />
      </>}</Panel>
    <Panel title="Synthetic redaction comparison" actions={<button className="button" disabled={busy} onClick={() => void showPreview()}>{busy ? 'Waiting for gateway…' : 'Run safe sample'}</button>}>
      {failure && <p className="notice" role="alert">{failure}</p>}{preview ? <div className="split equal"><div><h3>Sanitized sample description</h3><pre>Synthetic contact: [email address]</pre></div><div><h3>Gateway redacted output</h3><pre>{preview}</pre></div></div> :
        <p className="small muted">Run a predefined synthetic sample to see the gateway’s redacted output. Stored events contain entity categories and decisions.</p>}
    </Panel>
    {selected && <Modal title="Data protection event" description="Sensitive values are omitted from event listings." open onOpenChange={() => setSelected(undefined)} drawer>
      <Details fields={[
        ['Record', <code>{selected.event_id}</code>], ['Scan', <code>{selected.scan_id}</code>], ['Entity', textLabel(selected.entity_type)],
        ['Classification', selected.classification], ['Action', <Badge value={selected.action_taken} />], ['Detected', <DateTime value={selected.created_at} />],
        ['Applied policy', 'Unavailable in this contract'], ['Agent attribution', 'Unavailable in this contract'],
      ]} /></Modal>}
  </div>;
}
