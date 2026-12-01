import type { ApiPaths } from './api.generated';

type Path = `/v1/${string}` | `/api/v1/${string}` | `/health/${string}`;
type Query = Record<string, string | number | boolean | null | undefined>;
type Method = 'delete' | 'get' | 'patch' | 'post' | 'put';
type Options = { signal?: AbortSignal; query?: Query; method?: Uppercase<Method>; body?: unknown; acceptStatus?: number;
  tenant?: string; accept?: 'application/json' | 'application/x-ndjson' | 'text/event-stream' | 'text/csv'; lastEventId?: string };
type Parser<T> = { parse(value: unknown): T };
const MAX_JSON_RESPONSE_BYTES = 16 * 1024 * 1024;

export type ApiPath = keyof ApiPaths & Path;
export type ApiMethod<P extends ApiPath> = keyof ApiPaths[P] & Method;
type Operation<P extends ApiPath, M extends ApiMethod<P>> = ApiPaths[P][M];
type Field<O, K extends string> = K extends keyof O ? O[K] : never;
export type ApiBody<P extends ApiPath, M extends ApiMethod<P>> = Exclude<Field<Operation<P, M>, 'body'>, undefined>;
export type ApiResult<P extends ApiPath, M extends ApiMethod<P>> = Field<Operation<P, M>, 'response'>;
export type ApiOptions<P extends ApiPath, M extends ApiMethod<P>> = Pick<Options, 'signal' | 'tenant' | 'acceptStatus' | 'accept' | 'lastEventId'> & {
  query?: Field<Operation<P, M>, 'query'>;
} & (Operation<P, M> extends { path: infer Params } ? { params: Params } : { params?: never })
  & (Operation<P, M> extends { body: infer Body } ? { body: Body } : { body?: Field<Operation<P, M>, 'body'> });

export type GetPath = { [P in ApiPath]: 'get' extends ApiMethod<P> ? P : never }[ApiPath];

export class ApiError extends Error {
  readonly status: number;

  constructor(status: number) {
    super(({ 0: 'The gateway could not be reached.', 401: 'Your session has expired.', 403: 'The gateway denied access.',
      404: 'The gateway could not find this resource.', 409: 'The resource changed. Refresh and try again.',
      422: 'The gateway rejected the submitted values.', 429: 'The gateway is receiving too many requests.',
      502: 'The gateway returned an invalid or unavailable response.', 503: 'The gateway is unavailable.' } as Record<number, string>)[status]
      ?? 'The gateway could not complete this request.');
    this.status = status;
  }
}

export function pathId(value: string) {
  return encodeURIComponent(value);
}

export function combineAbortSignals(signals: AbortSignal[]): AbortSignal {
  // The DOM declarations in TypeScript 5.4 omit this browser method.
  const constructor = AbortSignal as typeof AbortSignal & { any(signals: AbortSignal[]): AbortSignal };
  return constructor.any(signals);
}

async function open(path: Path, options: Options): Promise<Response> {
  const url = new URL(path, location.origin);
  if (url.origin !== location.origin || !/^\/(?:v1|api\/v1|health)\//.test(url.pathname)) throw new ApiError(400);
  for (const [key, value] of Object.entries(options.query ?? {})) {
    if (value !== '' && value !== null && value !== undefined) url.searchParams.set(key, String(value));
  }
  const method = options.method ?? 'GET';
  const headers = new Headers({ Accept: options.accept ?? 'application/json' });
  if (options.tenant) headers.set('X-Tenant-ID', options.tenant);
  if (options.lastEventId) headers.set('Last-Event-ID', options.lastEventId);
  if (method !== 'GET') {
    const csrf = document.cookie.split(';').map(cookie => cookie.trim()).find(cookie => cookie.startsWith('ash_csrf='))?.slice(9);
    if (csrf) headers.set('X-CSRF-Token', csrf);
    else if (path !== '/v1/auth/callback') throw new ApiError(401);
  }
  if (options.body !== undefined) headers.set('Content-Type', 'application/json');
  let response: Response;
  try {
    response = await fetch(url, { method, headers, credentials: 'same-origin', redirect: 'error', cache: 'no-store',
      signal: options.accept === 'text/event-stream' ? options.signal
        : options.signal ? combineAbortSignals([options.signal, AbortSignal.timeout(15_000)]) : AbortSignal.timeout(15_000),
      body: options.body === undefined ? undefined : JSON.stringify(options.body) });
  } catch (error) {
    if (options.signal?.aborted) throw error;
    throw new ApiError(0);
  }
  if (!response.ok && response.status !== options.acceptStatus) {
    if (response.status === 401 && path !== '/v1/auth/me') window.dispatchEvent(new Event('agentshield:session-expired'));
    throw new ApiError(response.status);
  }
  return response;
}

export async function request<T>(path: Path, schema: Parser<T>, options: Options = {}): Promise<T> {
  const response = await open(path, options);
  try {
    if (response.status === 204) return schema.parse(undefined);
    const contentType = response.headers.get('content-type')?.split(';', 1)[0]?.trim().toLowerCase();
    if (contentType !== 'application/json' || !response.body) throw new Error('Unexpected response type');
    const reader = response.body.getReader();
    const decoder = new TextDecoder('utf-8', { fatal: true });
    const chunks: string[] = [];
    let received = 0;
    try {
      if (Number(response.headers.get('content-length')) > MAX_JSON_RESPONSE_BYTES) throw new Error('Response exceeds limit');
      for (let chunk = await reader.read(); !chunk.done; chunk = await reader.read()) {
        const { value } = chunk;
        received += value.byteLength;
        if (received > MAX_JSON_RESPONSE_BYTES) throw new Error('Response exceeds limit');
        chunks.push(decoder.decode(value, { stream: true }));
      }
      chunks.push(decoder.decode());
    } catch (error) {
      void reader.cancel().catch(() => undefined);
      throw error;
    } finally {
      reader.releaseLock();
    }
    return schema.parse(JSON.parse(chunks.join('')));
  } catch {
    throw new ApiError(502);
  }
}

function routePath(route: ApiPath, params: Record<string, unknown> | undefined): Path {
  return route.replace(/\{([^}]+)\}/g, (_, key: string) => {
    const value = params?.[key];
    if (typeof value !== 'string' && typeof value !== 'number') throw new ApiError(400);
    return pathId(String(value));
  }) as Path;
}

export function apiRequest<P extends ApiPath, M extends ApiMethod<P>, T>(method: M, route: P, schema: Parser<T>, options: ApiOptions<P, M>) {
  return request(routePath(route, options.params as Record<string, unknown> | undefined), schema, {
    ...options, method: method.toUpperCase() as Uppercase<Method>, query: options.query as Query | undefined,
  });
}

export function apiOpen<P extends GetPath>(route: P, options: ApiOptions<P, 'get' & ApiMethod<P>>) {
  return open(routePath(route, options.params as Record<string, unknown> | undefined), { ...options, query: options.query as Query | undefined });
}

export function errorText(error: unknown) {
  return error instanceof ApiError ? error.message : 'The request could not be completed.';
}
