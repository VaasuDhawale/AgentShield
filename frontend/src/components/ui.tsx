import * as Dialog from '@radix-ui/react-dialog';
import * as Tooltip from '@radix-ui/react-tooltip';
import { Activity, ChevronDown, CircleAlert, Search, X } from 'lucide-react';
import { useRef, useState, type ReactNode, type RefObject, type SelectHTMLAttributes } from 'react';
import { errorText } from '../services/http';

export function PageHeader({ title, description, actions }: { title: string; description?: string; actions?: ReactNode }) {
  return <header className="page-header"><div><h1>{title}</h1>{description && <p>{description}</p>}</div>{actions && <div className="row">{actions}</div>}</header>;
}

export function Panel({ title, actions, children, flush = false }: { title: string; actions?: ReactNode; children: ReactNode; flush?: boolean }) {
  return <section className="surface"><header className="panel-head"><h2>{title}</h2>{actions}</header><div className={flush ? undefined : 'panel-body'}>{children}</div></section>;
}

export function EmptyState({ title = 'No records', detail = 'Records appear here as the gateway receives them.' }: { title?: string; detail?: string }) {
  return <div className="empty"><Activity size={23} aria-hidden="true" /><h3>{title}</h3><p>{detail}</p></div>;
}

export function ErrorState({ error, retry }: { error: unknown; retry?: () => void }) {
  return <div className="empty" role="alert"><CircleAlert size={24} aria-hidden="true" /><h3>Request unavailable</h3><p>{errorText(error)}</p>{retry && <button className="button" onClick={retry}>Try again</button>}</div>;
}

export function Loading() {
  return <div role="status" aria-label="Loading" className="skeleton" />;
}

export const textLabel = (value: string) => value.replaceAll('_', ' ').toLowerCase().replace(/^./, char => char.toUpperCase());
const tones: Record<string, string> = { CRITICAL: 'critical', HIGH: 'high', MEDIUM: 'medium', LOW: 'low', INFO: 'info',
  ALLOW: 'low', DENY: 'critical', BLOCK: 'high', PENDING: 'medium', REQUIRE_APPROVAL: 'medium', APPROVED: 'low',
  ACTIVE: 'low', UP: 'low', CONNECTED: 'low', HEALTHY: 'low', DOWN: 'critical', FAILED: 'critical', REJECTED: 'high',
  RECONNECTING: 'medium', PAUSED: 'medium', DISCONNECTED: 'high' };

export function Badge({ value, dot = false }: { value: string | null | undefined; dot?: boolean }) {
  return <span className="badge" data-tone={tones[value ?? '']}>{dot && <span className="dot" aria-hidden="true" />}{value ? textLabel(value) : 'Unavailable'}</span>;
}

export function DateTime({ value }: { value: string | null | undefined }) {
  return value ? <time dateTime={value} title={value}>{new Date(value).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })}</time> : <span className="muted">Unavailable</span>;
}

export function Metric({ title, value, description, icon }: { title: string; value: string | number | null | undefined; description: string; icon?: ReactNode }) {
  return <div className="metric surface"><div className="spread small muted"><span>{title}</span>{icon}</div><strong>{value ?? '—'}</strong><span className="small muted">{description}</span></div>;
}

type Column<Row> = { title: string; render: (row: Row) => ReactNode };
export function DataTable<Row>({ label, rows, columns, rowKey, empty }: { label: string; rows: Row[]; columns: Column<Row>[]; rowKey: (row: Row) => string; empty?: string }) {
  if (!rows.length) return <EmptyState detail={empty} />;
  return <div className="table-wrap" tabIndex={0} role="region" aria-label={label}><table aria-label={label}><thead><tr>{columns.map(column => <th key={column.title} scope="col">{column.title}</th>)}</tr></thead>
    <tbody>{rows.map(row => <tr key={rowKey(row)}>{columns.map(column => <td key={column.title}>{column.render(row)}</td>)}</tr>)}</tbody></table></div>;
}

export function Details({ fields }: { fields: ReadonlyArray<readonly [string, ReactNode]> }) {
  return <dl className="detail-list">{fields.map(([label, value]) => <Detail key={label} label={label} value={value} />)}</dl>;
}

function Detail({ label, value }: { label: string; value: ReactNode }) {
  return <><dt>{label}</dt><dd>{value ?? <span className="muted">Unavailable</span>}</dd></>;
}

export function Select({ label, options, ...props }: SelectHTMLAttributes<HTMLSelectElement> & { label: string; options: readonly (string | { value: string; label: string })[] }) {
  return <label className="field">{label}<span className="select-wrap"><select {...props} className="select">{options.map(option => typeof option === 'string'
    ? <option key={option} value={option}>{textLabel(option)}</option> : <option key={option.value} value={option.value}>{option.label}</option>)}</select><ChevronDown size={15} aria-hidden="true" /></span></label>;
}

export function SearchInput({ value, onChange, label = 'Search records' }: { value: string; onChange: (value: string) => void; label?: string }) {
  return <label className="field">{label}<span className="row" style={{ flexWrap: 'nowrap' }}><Search size={15} aria-hidden="true" /><input className="input" type="search" value={value} onChange={event => onChange(event.target.value)} /></span></label>;
}

export function Pagination({ page, count, next, previous }: { page: number; count?: number; next?: () => void; previous?: () => void }) {
  return <nav className="pagination spread" aria-label="Results pagination"><span className="small muted">Page {page}{count !== undefined ? ` · ${count.toLocaleString()} records` : ''}</span><div className="row"><button className="button" disabled={!previous} onClick={previous}>Previous</button><button className="button" disabled={!next} onClick={next}>Next</button></div></nav>;
}

export function Modal({ title, description, children, open, onOpenChange, drawer = false, initialFocus }: { title: string; description: string; children: ReactNode;
  open: boolean; onOpenChange: (open: boolean) => void; drawer?: boolean; initialFocus?: RefObject<HTMLElement> }) {
  const opener = useRef<HTMLElement | null>(null);
  return <Dialog.Root open={open} onOpenChange={onOpenChange}><Dialog.Portal><Dialog.Overlay className="overlay" />
    <Dialog.Content className={`dialog${drawer ? ' drawer' : ''}`} onOpenAutoFocus={event => {
      opener.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      if (initialFocus?.current) {
        event.preventDefault();
        initialFocus.current.focus();
      }
    }} onCloseAutoFocus={event => {
      if (opener.current?.isConnected) { event.preventDefault(); opener.current.focus(); }
    }}><div className="panel-head"><div><Dialog.Title asChild><h2>{title}</h2></Dialog.Title>
      <Dialog.Description asChild><p className="small muted">{description}</p></Dialog.Description></div><Dialog.Close asChild><button className="icon-button" aria-label="Close"><X size={18} /></button></Dialog.Close></div>
      <div className="panel-body stack">{children}</div></Dialog.Content></Dialog.Portal></Dialog.Root>;
}

export function Confirm({ title, detail, action, close, onConfirm, danger }: { title: string; detail: string; action: string;
  close: () => void; onConfirm: () => Promise<void>; danger?: boolean }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>();
  async function submit() {
    setBusy(true);
    setError(undefined);
    try { await onConfirm(); close(); } catch (failure) { setError(failure); } finally { setBusy(false); }
  }
  return <Modal title={title} description={detail} open onOpenChange={open => { if (!open && !busy) close(); }}>
    {error !== undefined && <p className="notice" role="alert">{errorText(error)}</p>}
    <div className="row"><button className="button" disabled={busy} onClick={close}>Cancel</button>
      <button className={`button ${danger ? 'danger' : 'primary'}`} disabled={busy} onClick={() => void submit()}>{busy ? 'Waiting for gateway…' : action}</button></div>
  </Modal>;
}

export function Tip({ label, children }: { label: string; children: ReactNode }) {
  return <Tooltip.Root><Tooltip.Trigger asChild>{children}</Tooltip.Trigger><Tooltip.Portal><Tooltip.Content className="tooltip" sideOffset={7}>{label}</Tooltip.Content></Tooltip.Portal></Tooltip.Root>;
}
