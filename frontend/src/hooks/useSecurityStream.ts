import { useEffect, useState } from 'react';
import { event, id, type AuditEvent } from '../services/contracts';
import { ApiError, apiOpen, combineAbortSignals } from '../services/http';

const historyLimit = 200;
const eventLimit = 32_768;
type State = 'CONNECTING' | 'CONNECTED' | 'RECONNECTING' | 'DISCONNECTED' | 'FORBIDDEN';

export function useSecurityStream(tenant: string) {
  const [state, setState] = useState<State>('CONNECTING');
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [epoch, setEpoch] = useState(0);
  useEffect(() => {
    const lifetime = new AbortController();
    let cursor: string | undefined;
    let retryTimer: number | undefined;
    let failures = 0;
    let watched: number | undefined;
    async function connect() {
      if (lifetime.signal.aborted) return;
      const connection = new AbortController();
      function watchdog() { clearTimeout(watched); watched = window.setTimeout(() => connection.abort(), 22_000); }
      watchdog();
      try {
        const response = await apiOpen('/api/v1/events/stream', { accept: 'text/event-stream', tenant, lastEventId: cursor,
          signal: combineAbortSignals([lifetime.signal, connection.signal]) });
        if (!response.ok || !response.body || !response.headers.get('content-type')?.startsWith('text/event-stream')) throw new Error('Stream unavailable');
        const reader = response.body.getReader();
        try {
          const decode = new TextDecoder();
          let buffer = '';
          let batch: AuditEvent[] = [];
          while (!lifetime.signal.aborted) {
            const result = await reader.read();
            if (result.done) break;
            watchdog();
            buffer += decode.decode(result.value, { stream: true });
            let boundary = buffer.indexOf('\n\n');
            while (boundary !== -1) {
              if (boundary > eventLimit) throw new Error('Invalid event size');
              const frame = buffer.slice(0, boundary).split('\n');
              buffer = buffer.slice(boundary + 2);
              boundary = buffer.indexOf('\n\n');
              if (frame.includes('event: busy')) throw new Error('Stream at capacity');
              const eventId = frame.find(line => line.startsWith('id: '))?.slice(4);
              const parsedId = id.safeParse(eventId);
              if (frame.includes('event: cursor') && parsedId.success) cursor = parsedId.data;
              if (frame.includes('event: security')) {
                const data = frame.filter(line => line.startsWith('data: ')).map(line => line.slice(6)).join('\n');
                const record = event.parse(JSON.parse(data));
                if (record.tenant_id !== tenant || record.event_id !== eventId) { setEvents([]); setState('FORBIDDEN'); return; }
                cursor = record.event_id;
                batch.push(record);
              }
              if (frame.some(line => line.startsWith(':')) || parsedId.success) { failures = 0; setState('CONNECTED'); }
            }
            if (buffer.length > eventLimit) throw new Error('Invalid event size');
            if (batch.length) {
              const received = batch;
              batch = [];
              setEvents(old => [...new Map([...old, ...received].map(item => [item.event_id, item])).values()].slice(-historyLimit));
            }
          }
        } finally { void reader.cancel().catch(() => undefined); }
      } catch (error) {
        if (lifetime.signal.aborted) return;
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) {
          setEvents([]); setState('FORBIDDEN'); return;
        }
        if (error instanceof ApiError && (error.status === 404 || error.status === 422)) {
          setState('DISCONNECTED'); return;
        }
      }
      finally { clearTimeout(watched); connection.abort(); }
      if (!lifetime.signal.aborted) {
        setState('RECONNECTING');
        retryTimer = window.setTimeout(() => void connect(), Math.min(20_000, 1_000 * 2 ** Math.min(failures++, 5)));
      }
    }
    void connect();
    return () => { lifetime.abort(); clearTimeout(watched); clearTimeout(retryTimer); };
  }, [tenant, epoch]);
  return { state, events, restart: () => { setEvents([]); setState('CONNECTING'); setEpoch(value => value + 1); } };
}
