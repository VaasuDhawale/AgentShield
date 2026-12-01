import { resolve } from 'node:path';
import { existsSync } from 'node:fs';
import { defineConfig, devices } from '@playwright/test';

const backend = resolve('..', 'backend');
const windows = process.platform === 'win32';
const localPython = resolve(backend, '.venv', windows ? 'Scripts/python.exe' : 'bin/python');
const retainedPython = resolve(backend, '.venv-phase16', 'env', 'Scripts', 'python.exe');
const explicitPython = process.env.AGENTSHIELD_QA_PYTHON;
const pythonPath = explicitPython === undefined
  ? [localPython, retainedPython].find(existsSync) : resolve(explicitPython);
if (explicitPython !== undefined && (!pythonPath || !existsSync(pythonPath))) {
  throw new Error('AGENTSHIELD_QA_PYTHON must identify an existing Python executable');
}
if (windows && pythonPath && /["%]/.test(pythonPath)) throw new Error('Unsupported characters in the Python executable path');
const python = pythonPath === undefined ? 'python' : windows ? `"${pythonPath}"` : `'${pythonPath.replaceAll("'", "'\\''")}'`;

export default defineConfig({
  testDir: './tests/e2e',
  testMatch: 'phase16.spec.ts',
  workers: 1,
  retries: 0,
  timeout: 45_000,
  use: {
    ...devices['Desktop Chrome'],
    channel: process.env.AGENTSHIELD_QA_BROWSER_CHANNEL,
    baseURL: 'http://127.0.0.1:3000',
    launchOptions: { chromiumSandbox: true },
  },
  webServer: [
    { command: `${python} -m fixtures.FIXTURE_phase16_server`, cwd: backend,
      env: { ENVIRONMENT: 'test', PYTHONPATH: resolve(backend, 'tests'), PYTHONDONTWRITEBYTECODE: '1' },
      url: 'http://127.0.0.1:8000/health/live', reuseExistingServer: false },
    { command: 'npm --ignore-scripts run preview -- --host 127.0.0.1 --port 3000',
      url: 'http://127.0.0.1:3000', reuseExistingServer: false },
  ],
});
