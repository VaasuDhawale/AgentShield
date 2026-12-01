import { useState } from 'react';
import { useSession } from '../app/session';
import { apiOpen, errorText, type ApiMethod, type ApiOptions, type GetPath } from '../services/http';

export function useReportDownload() {
  const { user, signal } = useSession();
  const [downloading, setDownloading] = useState(false);
  const [error, setError] = useState('');
  async function download<P extends GetPath>(path: P, options: ApiOptions<P, 'get' & ApiMethod<P>>, name: string, format: 'csv' | 'json') {
    setDownloading(true);
    setError('');
    try {
      const accept = format === 'csv' ? 'text/csv' : 'application/json';
      const result = await apiOpen(path, { ...options, tenant: user.active_tenant_id, signal, accept });
      if (!result.headers.get('content-type')?.startsWith(accept)) throw new Error('Unexpected report type');
      const report = await result.blob();
      if (signal.aborted) return;
      const href = URL.createObjectURL(report);
      const link = document.createElement('a');
      link.href = href;
      link.download = `${name}.${format}`;
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(href), 1_000);
    } catch (failure) {
      if (!signal.aborted) setError(errorText(failure));
    } finally {
      setDownloading(false);
    }
  }
  return { download, downloading, error };
}
