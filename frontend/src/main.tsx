import '@fontsource-variable/inter';
import '@fontsource-variable/jetbrains-mono';
import './styles/theme.css';
import * as Tooltip from '@radix-ui/react-tooltip';
import { lazy } from 'react';
import { createRoot } from 'react-dom/client';
import { BrowserRouter, Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { permitted, routeItem } from './app/navigation';
import { SessionGate, useSession } from './app/session';
import { ThemeProvider } from './app/theme';
import { EmptyState, PageHeader, Panel } from './components/ui';
import { AppShell, Login } from './layouts/AppShell';

const Overview = lazy(() => import('./pages/Overview'));
const Live = lazy(() => import('./pages/Monitoring').then(module => ({ default: module.Live })));
const Threats = lazy(() => import('./pages/Monitoring').then(module => ({ default: module.Threats })));
const Audit = lazy(() => import('./pages/Monitoring').then(module => ({ default: module.Audit })));
const Agents = lazy(() => import('./pages/Agents').then(module => ({ default: module.Agents })));
const Topology = lazy(() => import('./pages/Agents').then(module => ({ default: module.Topology })));
const Executions = lazy(() => import('./pages/Agents').then(module => ({ default: module.Executions })));
const Playground = lazy(() => import('./pages/Protection').then(module => ({ default: module.Playground })));
const Protection = lazy(() => import('./pages/Protection').then(module => ({ default: module.Protection })));
const Approvals = lazy(() => import('./pages/Governance').then(module => ({ default: module.Approvals })));
const Policies = lazy(() => import('./pages/Governance').then(module => ({ default: module.Policies })));
const Mcp = lazy(() => import('./pages/Governance').then(module => ({ default: module.Mcp })));
const Analytics = lazy(() => import('./pages/Overview').then(module => ({ default: module.Analytics })));
const Alerts = lazy(() => import('./pages/SecurityIntelligence').then(module => ({ default: module.Alerts })));
const Health = lazy(() => import('./pages/Administration').then(module => ({ default: module.Health })));
const Users = lazy(() => import('./pages/Administration').then(module => ({ default: module.Users })));
const Settings = lazy(() => import('./pages/Administration').then(module => ({ default: module.Settings })));
const Incidents = lazy(() => import('./pages/Administration').then(module => ({ default: module.Incidents })));

function Gated({ page: Page }: { page: typeof Overview }) {
  const { user } = useSession();
  const { pathname } = useLocation();
  const route = routeItem(pathname);
  if ('permission' in route && !permitted(user, route.permission)) return <div className="stack"><PageHeader title={route.label} /><Panel title="Workspace access"><EmptyState title="Insufficient permission" detail="The current workspace role cannot open this page." /></Panel></div>;
  return <Page />;
}

const pages = { '/': Overview, '/live': Live, '/alerts': Alerts, '/threats': Threats, '/audit': Audit, '/agents/*': Agents, '/topology': Topology,
  '/executions': Executions, '/playground': Playground, '/data-protection': Protection, '/approvals': Approvals, '/policies': Policies,
  '/mcp/*': Mcp, '/incidents': Incidents, '/analytics': Analytics, '/health': Health, '/integrations': Mcp, '/users': Users, '/settings': Settings };

const root = document.getElementById('root');
if (!root) throw new Error('Missing AgentShield root');
createRoot(root).render(<ThemeProvider><Tooltip.Provider delayDuration={300}><BrowserRouter>
  <SessionGate anonymous={(state, retry) => <Login state={state} retry={retry} />} authenticated={<Routes>
    <Route path="/login" element={<Navigate to="/" replace />} /><Route path="/auth/callback" element={<Navigate to="/" replace />} />
    <Route element={<AppShell />}>{Object.entries(pages).map(([path, page]) => <Route key={path} path={path} element={<Gated page={page} />} />)}
      <Route path="*" element={<Panel title="Page unavailable"><EmptyState title="Page not found" detail="Select a workspace from the main navigation." /></Panel>} />
    </Route>
  </Routes>} />
</BrowserRouter></Tooltip.Provider></ThemeProvider>);
