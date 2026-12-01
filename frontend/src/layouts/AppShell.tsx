import * as Menu from '@radix-ui/react-dropdown-menu';
import { Bell, ChevronDown, ChevronRight, CircleUserRound, LockKeyhole, Menu as MenuIcon, Monitor, Moon, PanelLeftClose,
  PanelLeftOpen, Radio, Search, ShieldCheck, Sun, X } from 'lucide-react';
import { Suspense, useEffect, useRef, useState } from 'react';
import { Link, NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import { navigation, permitted, routeItem } from '../app/navigation';
import { startLogin, useApi, useSession } from '../app/session';
import { useTheme, type Theme } from '../app/theme';
import { Badge, EmptyState, ErrorState, Loading, Modal, SearchInput, Tip } from '../components/ui';
import { liveHealth, securityAlerts, system } from '../services/contracts';
import { errorText } from '../services/http';

function Brand({ link = false }: { link?: boolean }) {
  const mark = <><span className="brand-mark"><ShieldCheck size={21} strokeWidth={2} aria-hidden="true" /></span><span className="rail-text">AgentShield</span></>;
  return link ? <Link className="brand" to="/" aria-label="AgentShield overview">{mark}</Link> : <div className="brand">{mark}</div>;
}

const themes = [{ name: 'dark', icon: Moon }, { name: 'light', icon: Sun }, { name: 'system', icon: Monitor }] as const;
export function ThemeToggle() {
  const { theme, setTheme } = useTheme();
  const Icon = themes.find(item => item.name === theme)?.icon ?? Moon;
  return <Menu.Root><Menu.Trigger asChild><button className="icon-button" aria-label="Change theme"><Icon size={16} /></button></Menu.Trigger>
    <Menu.Portal><Menu.Content className="dropdown" align="end" sideOffset={7}><Menu.RadioGroup value={theme} onValueChange={value => setTheme(value as Theme)}>
      {themes.map(({ name, icon: ThemeIcon }) => <Menu.RadioItem className="menu-item" key={name} value={name}><ThemeIcon size={15} />{name[0]?.toUpperCase()}{name.slice(1)}<Menu.ItemIndicator>✓</Menu.ItemIndicator></Menu.RadioItem>)}
    </Menu.RadioGroup></Menu.Content></Menu.Portal></Menu.Root>;
}

function Workspace() {
  const { user, switchTenant } = useSession();
  return <Menu.Root><Menu.Trigger asChild><button className="button workspace" aria-label={`Workspace: ${user.active_tenant_name}`}>
    <span className="brand-mark" style={{ width: 24, height: 24 }}><LockKeyhole size={13} /></span><span className="rail-text">{user.active_tenant_name}</span><ChevronDown className="rail-text" size={14} />
  </button></Menu.Trigger><Menu.Portal><Menu.Content className="dropdown" sideOffset={7} align="start">
    <Menu.RadioGroup value={user.active_tenant_id} onValueChange={value => void switchTenant(value)}>
      {user.available_tenants.map(tenant => <Menu.RadioItem className="menu-item" key={tenant.id} value={tenant.id}>
        {tenant.name}<Menu.ItemIndicator>✓</Menu.ItemIndicator></Menu.RadioItem>)}
    </Menu.RadioGroup>
  </Menu.Content></Menu.Portal></Menu.Root>;
}

function Account({ sidebar = false }: { sidebar?: boolean }) {
  const { user, logout } = useSession();
  const navigate = useNavigate();
  const [error, setError] = useState<unknown>();
  const [busy, setBusy] = useState(false);
  async function signOut() {
    setBusy(true);
    try { await logout(); navigate('/login', { replace: true }); } catch (failure) { setError(failure); } finally { setBusy(false); }
  }
  const accountName = user.full_name || user.email;
  return <><Menu.Root><Menu.Trigger asChild><button className={sidebar ? 'button workspace' : 'icon-button'}
    aria-label={sidebar ? `${accountName}, user account` : 'User account'}>
    <CircleUserRound size={17} />{sidebar && <span className="rail-text">{accountName}</span>}</button></Menu.Trigger>
    <Menu.Portal><Menu.Content className="dropdown" align={sidebar ? 'start' : 'end'} side={sidebar ? 'top' : 'bottom'} sideOffset={7}>
      <Menu.Label className="menu-item muted">{user.active_role ?? 'Workspace member'}</Menu.Label>
      <Menu.Item className="menu-item" onSelect={() => navigate('/settings')}>Account settings</Menu.Item><Menu.Item className="menu-item" disabled={busy} onSelect={() => void signOut()}>Sign out</Menu.Item>
    </Menu.Content></Menu.Portal></Menu.Root>{error !== undefined && <Modal title="Sign out unavailable" description="The gateway did not confirm the end of this session." open onOpenChange={() => setError(undefined)}><ErrorState error={error} /><button className="button" onClick={() => void signOut()}>Retry sign out</button></Modal>}</>;
}

export function AppShell() {
  const { user } = useSession();
  const [compact, setCompact] = useState(false);
  const [mobile, setMobile] = useState(false);
  const [command, setCommand] = useState(false);
  const [notifications, setNotifications] = useState(false);
  const [search, setSearch] = useState('');
  const opener = useRef<HTMLButtonElement>(null);
  const location = useLocation();
  const main = useRef<HTMLElement>(null);
  const mobileClose = useRef<HTMLButtonElement>(null);
  const health = useApi('/health/live', liveHealth, { interval: 30_000 });
  const env = useApi('/v1/system/status', system, {});
  const alerts = useApi('/api/v1/intelligence/alerts', securityAlerts, { enabled: permitted(user, 'audit:read'),
    query: { acknowledged: false, page: 1 }, interval: 15_000 });
  const hasAlerts = Boolean(alerts.data?.items.length);
  const navigate = useNavigate();
  const matches = navigation.flatMap(group => group.items).filter(item => permitted(user, item.permission) && item.label.toLowerCase().includes(search.trim().toLowerCase()));

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') { event.preventDefault(); setCommand(open => !open); }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);
  useEffect(() => { document.title = `${routeItem(location.pathname).label} · AgentShield`; main.current?.focus(); }, [location.pathname]);
  useEffect(() => { if (mobile) mobileClose.current?.focus(); }, [mobile]);

  function closeMobile() { setMobile(false); requestAnimationFrame(() => opener.current?.focus()); }
  const connection = health.isPending ? 'CONNECTING' : health.isSuccess && health.data.status === 'ok' ? 'CONNECTED' : 'DISCONNECTED';

  return <div className={`app${compact ? ' compact' : ''}`}>
    <a href="#main" className="skip">Skip to main content</a>
    {mobile && <button type="button" className="rail-scrim" onClick={closeMobile} aria-label="Close navigation" tabIndex={-1} />}
    <aside className={`sidebar${mobile ? ' mobile-open' : ''}`} id="side-rail" aria-label="Workspace navigation" onKeyDown={event => { if (mobile && event.key === 'Escape') closeMobile(); }}>
      <div className="spread"><Brand link /><button ref={mobileClose} className="icon-button mobile-toggle" aria-label="Close menu" onClick={closeMobile}><X size={17} /></button></div>
      <Workspace />
      <nav className="nav-scroll" aria-label="Primary">
        {navigation.map(group => {
          const items = group.items.filter(item => permitted(user, item.permission));
          if (!items.length) return null;
          return <div className="nav-group" key={group.group}><div className="nav-label">{group.group}</div>{items.map(item => {
            const link = <NavLink className="nav-link" to={item.path} end={item.path !== '/agents'} aria-label={item.label} onClick={() => setMobile(false)}><item.icon size={16} aria-hidden="true" /><span className="rail-text">{item.label}</span></NavLink>;
            return compact && !mobile ? <Tip key={item.path} label={item.label}>{link}</Tip> : <div key={item.path}>{link}</div>;
          })}</div>;
        })}
      </nav>
      <div className="rail-footer"><div className="row"><Radio size={15} className="muted" aria-hidden="true" /><span className="rail-text"><Badge value={connection} dot /></span><span className="sr-only">Gateway {connection.toLowerCase()}</span></div><Account sidebar /></div>
    </aside>
    <div className="viewport" ref={node => { if (node) node.inert = mobile; }}>
      <header className="topbar">
        <div className="row" style={{ minWidth: 0 }}><button ref={opener} className="icon-button mobile-toggle" aria-label="Open navigation" aria-controls="side-rail" aria-expanded={mobile} onClick={() => setMobile(true)}><MenuIcon size={18} /></button>
          <button className="icon-button desktop-toggle" aria-label={compact ? 'Expand sidebar' : 'Collapse sidebar'} aria-expanded={!compact} onClick={() => setCompact(value => !value)}>{compact ? <PanelLeftOpen size={17} /> : <PanelLeftClose size={17} />}</button>
          <nav className="row small crumb" aria-label="Breadcrumb"><span className="wide-label">Workspace</span><ChevronRight className="wide-label" size={13} /><span aria-current="page">{routeItem(location.pathname).label}</span></nav></div>
        <div className="row"><span className="wide-label"><Badge value={env.data?.environment ?? 'UNAVAILABLE'} /></span>
          <button className="button" aria-label="Search workspace Ctrl K" aria-keyshortcuts="Control+K Meta+K" onClick={() => setCommand(true)}>
            <Search size={16} aria-hidden="true" /><span className="wide-label">Search workspace</span>{' '}
            <kbd className="small muted wide-label" aria-hidden="true">Ctrl K</kbd>
          </button>
          {permitted(user, 'audit:read') && <button className="icon-button"
            aria-label={hasAlerts ? 'Notifications, unacknowledged alerts' : 'Notifications'}
            onClick={() => setNotifications(true)}><Bell size={17} fill={hasAlerts ? 'currentColor' : 'none'} /></button>}
          <ThemeToggle /><Account />
        </div>
      </header>
      <main ref={main} id="main" className="content" tabIndex={-1}>
        <Suspense key={location.pathname} fallback={<Loading />}><Outlet /></Suspense>
      </main>
    </div>
    <Modal title="Search workspace" description="Find a page you have permission to access." open={command} onOpenChange={value => { setCommand(value); if (!value) setSearch(''); }}>
      <SearchInput label="Find a page" value={search} onChange={setSearch} /><div className="stack" style={{ maxHeight: '45dvh', overflow: 'auto' }}>
        {matches.map(item => <button key={item.path} className="button" onClick={() => { setCommand(false); setSearch(''); navigate(item.path); }}><item.icon size={16} />{item.label}</button>)}
        {!matches.length && <EmptyState title="No matching pages" detail="Try another search term." />}
      </div>
    </Modal>
    <Modal title="Notifications" description="Unacknowledged security alerts for this workspace." open={notifications} onOpenChange={setNotifications} drawer>
      <Link className="button" to="/alerts" onClick={() => setNotifications(false)}>Manage alerts</Link>
      {alerts.isPending ? <Loading /> : alerts.isError ? <ErrorState error={alerts.error} retry={() => void alerts.refetch()} /> : alerts.data?.items.length ? <ul className="timeline">{alerts.data.items.map(item => <li key={item.id}><span className="dot" /><div><Badge value={item.severity} /><p>{item.event_type.replaceAll('_', ' ')} · {item.count} occurrences</p><Link to={`/audit?event=${item.last_event_id}`} onClick={() => setNotifications(false)}>Open latest evidence</Link></div></li>)}</ul> : <EmptyState title="No unread security alerts" detail="The current workspace has no unacknowledged alert groups." />}
    </Modal>
  </div>;
}

export function Login({ state, retry }: { state: { kind: string; error?: unknown }; retry: () => void }) {
  const [error, setError] = useState<unknown>();
  const [loading, setLoading] = useState(false);
  async function signIn() { setLoading(true); setError(undefined); try { await startLogin(); } catch (failure) { setError(failure); setLoading(false); } }
  return <main className="login"><section className="login-side"><Brand /><div className="stack"><h1>Agent security operations</h1>
    <div className="login-features small"><div className="row"><Radio size={17} /> Live security events</div><div className="row"><ShieldCheck size={17} /> Policy enforcement and approval review</div><div className="row"><LockKeyhole size={17} /> Tenant-scoped audit evidence</div></div></div>
    <div className="login-figure" aria-hidden="true"><div className="brand-mark"><ShieldCheck size={42} strokeWidth={1.5} /></div></div></section>
    <section className="login-main"><div className="stack"><div className="spread"><h2>Sign in to AgentShield</h2><ThemeToggle /></div>
      <p className="muted">Continue with your organization’s identity provider to access your workspace.</p>
      {state.kind === 'checking' ? <Loading /> : <button className="button primary" disabled={loading} onClick={() => void signIn()}><LockKeyhole size={17} />{loading ? 'Connecting…' : 'Continue with SSO'}</button>}
      {(state.kind === 'error' || error !== undefined) && <div className="stack"><p className="notice" role="alert">{errorText(error ?? state.error)}</p><button className="button" onClick={retry}>Check gateway session</button></div>}
    </div></section></main>;
}
