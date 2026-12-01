import { QueryClient, QueryClientProvider, useQuery, useQueryClient } from '@tanstack/react-query';
import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from 'react';
import type { ZodType } from 'zod';
import { z } from 'zod';
import { ApiError, apiRequest, combineAbortSignals, type ApiMethod, type ApiOptions, type ApiPath, type GetPath } from '../services/http';
import { login, message, profile, tenantSwitch, type Profile } from '../services/contracts';

const pkceKey = 'agentshield:oidc';
const pendingLogin = z.object({ state: z.string(), expiresAt: z.number() });
const redirect = () => new URL('/auth/callback', location.origin).href;
type Session = { user: Profile; logout: () => Promise<void>; switchTenant: (id: string) => Promise<void> };
const SessionContext = createContext<(Session & { signal: AbortSignal }) | null>(null);
type State = { kind: 'checking' | 'signed-out' } | { kind: 'error'; error: unknown } | { kind: 'authenticated'; user: Profile };

export async function startLogin() {
  const result = await apiRequest('get', '/v1/auth/login', login, { query: { redirect_uri: redirect() } });
  const authorization = new URL(result.authorization_url);
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(authorization.hostname);
  if (authorization.username || authorization.password || (authorization.protocol !== 'https:' && (!loopback || authorization.protocol !== 'http:'))
    || authorization.searchParams.get('redirect_uri') !== redirect() || authorization.searchParams.get('state') !== result.state) throw new ApiError(502);
  sessionStorage.setItem(pkceKey, JSON.stringify({ state: result.state, expiresAt: Date.now() + 300_000 }));
  location.assign(authorization.href);
}

async function finishLogin() {
  const params = new URLSearchParams(location.search);
  history.replaceState(null, '', '/auth/callback');
  const code = params.get('code');
  const saved = sessionStorage.getItem(pkceKey);
  sessionStorage.removeItem(pkceKey);
  if (!code || !saved || params.getAll('state').length !== 1 || params.getAll('code').length !== 1 || params.has('error')) throw new ApiError(403);
  const flow = pendingLogin.parse(JSON.parse(saved));
  if (flow.state !== params.get('state') || flow.expiresAt < Date.now()) throw new ApiError(403);
  return apiRequest('post', '/v1/auth/callback', profile, { query: { redirect_uri: redirect() }, body: { code, state: flow.state } });
}

function ScopedSession({ children, session }: { children: ReactNode; session: Session }) {
  const [client] = useState(() => new QueryClient({ defaultOptions: {
    queries: { staleTime: 20_000, gcTime: 60_000, retry: (failureCount, error) =>
      failureCount === 0 && error instanceof ApiError && [0, 502, 503, 504].includes(error.status), refetchOnWindowFocus: true },
    mutations: { retry: false, gcTime: 0 },
  } }));
  const [lifetime] = useState(() => new AbortController());
  useEffect(() => () => { lifetime.abort(); void client.cancelQueries(); client.clear(); }, [client, lifetime]);
  return <SessionContext.Provider value={{ ...session, signal: lifetime.signal }}><QueryClientProvider client={client}>{children}</QueryClientProvider></SessionContext.Provider>;
}

export function SessionGate({ authenticated, anonymous }: { authenticated: ReactNode;
  anonymous: (state: Exclude<State, { kind: 'authenticated' }>, retry: () => void) => ReactNode }) {
  const [state, setState] = useState<State>({ kind: 'checking' });
  const [attempt, setAttempt] = useState(0);
  const generation = useRef(0);
  useEffect(() => {
    let active = true;
    const controller = new AbortController();
    const reconcile = async () => {
      const version = ++generation.current;
      try {
        const user = await apiRequest('get', '/v1/auth/me', profile, { signal: controller.signal });
        if (active && version === generation.current) setState({ kind: 'authenticated', user });
      } catch (error) {
        if (active && version === generation.current) setState(error instanceof ApiError && error.status === 401 ? { kind: 'signed-out' } : { kind: 'error', error });
      }
    };
    async function initialize() {
      if (location.pathname !== '/auth/callback') return reconcile();
      try {
        const user = await finishLogin();
        if (active) { history.replaceState(null, '', '/'); location.replace('/'); setState({ kind: 'authenticated', user }); }
      } catch (error) { if (active) setState({ kind: 'error', error }); }
    }
    void initialize();
    const expired = () => { ++generation.current; controller.abort(); setState({ kind: 'signed-out' }); };
    const refresh = () => { if (!controller.signal.aborted && document.visibilityState === 'visible' && location.pathname !== '/auth/callback') void reconcile(); };
    const channel = typeof BroadcastChannel === 'undefined' ? null : new BroadcastChannel('agentshield:session');
    if (channel) channel.onmessage = () => { setState({ kind: 'checking' }); setAttempt(value => value + 1); };
    window.addEventListener('agentshield:session-expired', expired);
    document.addEventListener('visibilitychange', refresh);
    const timer = window.setInterval(refresh, 60_000);
    return () => { active = false; controller.abort(); channel?.close(); clearInterval(timer);
      window.removeEventListener('agentshield:session-expired', expired); document.removeEventListener('visibilitychange', refresh); };
  }, [attempt]);

  function announce() {
    if (typeof BroadcastChannel === 'undefined') return;
    const channel = new BroadcastChannel('agentshield:session');
    channel.postMessage('changed');
    channel.close();
  }
  const retry = () => {
    if (location.pathname === '/auth/callback') history.replaceState(null, '', '/login');
    setState({ kind: 'checking' }); setAttempt(value => value + 1);
  };
  if (state.kind !== 'authenticated') return anonymous(state, retry);

  async function logout() {
    ++generation.current;
    await apiRequest('post', '/v1/auth/logout', message, {});
    ++generation.current;
    announce();
    setState({ kind: 'signed-out' });
  }
  async function switchTenant(id: string) {
    if (state.kind !== 'authenticated' || !state.user.available_tenants.some(tenant => tenant.id === id) || state.user.active_tenant_id === id) return;
    ++generation.current;
    setState({ kind: 'checking' });
    try {
      const result = await apiRequest('post', '/v1/auth/switch-tenant', tenantSwitch, { body: { tenant_id: id } });
      if (result.tenant_id !== id) throw new ApiError(502);
      announce(); retry();
    } catch (error) { setState({ kind: 'error', error }); }
  }
  return <ScopedSession key={`${state.user.id}:${state.user.active_tenant_id}`} session={{ user: state.user, logout, switchTenant }}>{authenticated}</ScopedSession>;
}

export function useSession() {
  const session = useContext(SessionContext);
  if (!session) throw new Error('Authenticated workspace required');
  return session;
}

export function useTenantRequest() {
  const { user, signal } = useSession();
  const cache = useQueryClient();
  return async <P extends ApiPath, M extends ApiMethod<P>, T>(method: M, path: P, schema: ZodType<T>, options: ApiOptions<P, M>) => {
    const tenant = user.active_tenant_id;
    const result = await apiRequest(method, path, schema, {
      ...options, tenant, signal: options.signal ? combineAbortSignals([signal, options.signal]) : signal,
    });
    if (!signal.aborted && method !== 'get' && path !== '/api/v1/policies/simulate') {
      const family = path.split('/').slice(0, path.startsWith('/api/') ? 4 : 3).join('/');
      const affected = [family, '/api/v1/console', '/api/v1/intelligence', '/api/v1/events', '/api/v1/audit', '/api/v1/traces'];
      if (path === '/api/v1/incidents/{incident_id}/suspend-agent') affected.push('/api/v1/agents');
      void cache.invalidateQueries({ predicate: record => record.queryKey[0] === tenant && typeof record.queryKey[1] === 'string'
        && affected.some(prefix =>
          record.queryKey[1] === prefix || String(record.queryKey[1]).startsWith(`${prefix}/`)) });
    }
    return result;
  };
}

export function useApi<P extends GetPath, T>(path: P, schema: ZodType<T>, options: ApiOptions<P, 'get' & ApiMethod<P>> & {
  enabled?: boolean; interval?: number;
}) {
  const { user, signal: workspace } = useSession();
  return useQuery({ queryKey: [user.active_tenant_id, path, options.params, options.query, options.acceptStatus],
    enabled: options.enabled, refetchInterval: options.interval,
    queryFn: ({ signal }) => apiRequest('get' as 'get' & ApiMethod<P>, path, schema, { ...options,
      signal: combineAbortSignals([workspace, signal]), tenant: path.startsWith('/health/') ? undefined : user.active_tenant_id }) });
}
