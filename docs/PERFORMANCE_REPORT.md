# Phase 16 performance report

**Date** 2026-12-01

The loopback benchmark started the real FastAPI app with Uvicorn and a temporary file-backed SQLite database in WAL mode. The fixture used synthetic identities and agent credentials, an in-process browser session store, and a synthetic OIDC provider response. No external provider received benchmark traffic. These measurements characterize the local fixture workloads.

## Gateway latency and concurrency

Each case used 24 measured requests after one warm-up. Three waves of eight concurrent requests shared four distinct authenticated users or four agent credentials, depending on the case. Percentiles use nearest rank, so p99 is the maximum of the 24 samples. The instrumented Python process served the app and drove the load with `tracemalloc` enabled.

| Workload | Run | Successful requests | p50 | p95 | p99 | Requests/s |
|---|---|---:|---:|---:|---:|---:|
| Authenticated tenant reads | Baseline | 24/24 | 96.024 ms | 126.753 ms | 132.491 ms | 63.07 |
| Authenticated tenant reads | Final | 24/24 | 90.744 ms | 113.314 ms | 114.190 ms | 71.57 |
| Scoped agent heartbeats | Baseline | 24/24 | 184.496 ms | 401.283 ms | 519.212 ms | 18.17 |
| Scoped agent heartbeats | Final | 24/24 | 190.123 ms | 340.077 ms | 528.391 ms | 20.68 |
| Agent event ingestion | Baseline | 24/24 | 187.561 ms | 409.411 ms | 413.335 ms | 20.43 |
| Agent event ingestion | Final | 24/24 | 186.387 ms | 357.504 ms | 359.903 ms | 22.27 |

A single run per configuration supports descriptive comparisons only. The heartbeat p99 rose in the final run. No production throughput or tail-latency claim follows from these samples.

The final fixture recheck with a separate ephemeral secret for each agent again returned 72/72 expected responses and 14 idle-stream statements. It ran while QA verification was in progress and shows the variability in a second local run.

| Recheck workload | p50 | p95 | p99 |
|---|---:|---:|---:|
| Authenticated tenant reads | 102.304 ms | 164.199 ms | 165.088 ms |
| Scoped agent heartbeats | 226.373 ms | 547.177 ms | 548.058 ms |
| Agent event ingestion | 202.196 ms | 363.558 ms | 426.365 ms |

### Python 3.12 completion runs

Each run submitted the same 72 measured requests with eight concurrent clients and four identities per workload. The latency run disabled `tracemalloc`. The second run enabled allocation tracing for the same workload. Percentiles include all observed HTTP responses and retain the time spent on failed requests.

| Workload | Allocation tracing | Expected responses | p50 | p95 | p99 | Requests/s |
|---|---|---:|---:|---:|---:|---:|
| Authenticated tenant reads | Off | 24/24 | 88.052 ms | 106.057 ms | 108.300 ms | 69.47 |
| Scoped agent heartbeats | Off | 24/24 | 153.537 ms | 296.534 ms | 333.278 ms | 25.01 |
| Agent event ingestion | Off | 24/24 | 158.437 ms | 323.794 ms | 354.350 ms | 24.50 |
| Authenticated tenant reads | On | 24/24 | 154.974 ms | 186.215 ms | 197.498 ms | 38.44 |
| Scoped agent heartbeats | On | 21/24 | 307.924 ms | 5,661.723 ms | 5,666.078 ms | 3.33 |
| Agent event ingestion | On | 24/24 | 312.145 ms | 574.303 ms | 670.652 ms | 13.85 |

The latency-only run exited 0 and recorded no SQLite errors. The instrumented run exited 1 after three heartbeat requests returned HTTP 500 with `SQLITE_BUSY`. A preceding instrumented run also exited 1 after two ingestion requests returned HTTP 500. The benchmark records SQLite error names without SQL or parameters and fails when any response differs from the expected status. SQLite write contention under the profiled workload remains a fixture limitation. The production PostgreSQL path remains unmeasured.

## Database and idle-stream optimization

- An authenticated idle SSE stream generated **44 SQL statements in six seconds** with the original fixed poll interval. It generated **14 in six seconds** with bounded idle backoff, about 68% fewer. Empty batches increase the delay up to one second. Activity restores the 250 ms polling interval, and each poll checks session and workspace authority. The regression checks the delay cap and confirms that a committed event resumes normal polling.
- The same connection budget now covers approval and audit subscriptions. Each approval iteration materializes at most 100 expirations and reads at most 100 notifications. Tests exercised saturation, slot reuse, and expiry processing across two batches. The audit-only idle query measurement above does not estimate approval throughput.
- The three load cases recorded 854 database statements in each run, including authorization checks and audit writes. Mean instrumented statement duration was 25.467 ms at baseline and 23.241 ms in the final run. No raw parameters were recorded. The SSE query remains tenant-scoped, ordered by sequence, and capped per batch.
- In the Python 3.12 completion runs, the latency-only pass recorded 854 statements at a mean of 17.569 ms. The traced run, which included failed requests, recorded 827 at a mean of 64.084 ms. Both recorded 14 idle-stream statements in six seconds.
- Health readiness probes now run independently in parallel. A synchronized regression proves that each probe can start before the other finishes. The loopback HTTP probe correctly returns 503 with PostgreSQL and Redis both unavailable. Live PostgreSQL query plans and real dependency outage durations need the disposable containers.
- Initial SQLite fixture testing without WAL returned 9 HTTP 500 responses in 24 ingestion requests and encountered a database file cleanup lock. Both comparable measurements above use the same WAL fixture and continuous SSE consumption. This fixture adjustment is local to QA.

## Memory and model loading

| Run | Current traced Python allocations after shutdown | Peak traced Python allocations |
|---|---:|---:|
| Baseline | 15,524,469 bytes | 17,356,262 bytes |
| Final | 15,514,856 bytes | 17,278,870 bytes |
| Python 3.12 traced run with three failed heartbeats | 13,590,934 bytes | 16,723,921 bytes |

These figures cover Python allocations in the integrated driver and server process. Native memory, OS working set, and growth under long-running load remain unmeasured. A reviewed ONNX artifact set was unavailable. Native startup and inference timings remain open. The [scanner evaluation](../evaluation/reports/MODEL_EVALUATION.md) includes deterministic pipeline latency, and the regression suite covers unavailable and timed-out detector behavior.

## Browser rendering and bundle size

Playwright measured the built console in Edge at 1280 × 720. Each run made five Agents page navigations in one browser context after fixture sign-in. p95 and p99 equal the maximum at this sample size. Time to visible table includes navigation, API responses, and the Playwright visibility check.

| Measurement | Baseline | Final |
|---|---:|---:|
| DOM content loaded, p50 / p95 / p99 | 21 / 57 / 57 ms | 21 / 43 / 43 ms |
| Agents table visible, p50 / p95 / p99 | 165 / 465 / 465 ms | 165 / 197 / 197 ms |
| Browser JavaScript heap, first to last sample | 11,837,420 to 24,893,260 bytes | 10,640,308 to 22,460,904 bytes |
| Cumulative CDP layout duration after five navigations | 37.16 ms | 43.59 ms |
| Entrypoint JavaScript, minified / gzip | 504.18 / 161.86 kB | 445.56 / 140.47 kB |
| Lazy chart JavaScript, minified / gzip | 639.73 / 219.38 kB | 639.73 / 219.38 kB |

Removing the route opacity animation and its unused motion dependency reduced the entrypoint by 58.62 kB minified and 21.39 kB gzip. The baseline browser run completed its profiling case while separate accessibility and form cases failed. The final suite passed all five cases on two runs. Its repeat profile reached DOM content loaded at 17 / 27 / 27 ms and the Agents table at 154 / 180 / 180 ms at p50 / p95 / p99. The browser samples describe these runs and cannot establish a rendering speedup or diagnose a memory leak. They use local latency, one browser and a synthetic workspace with four agents. The remaining chart chunk still triggers the build's size warning.

The latest recheck, after the dialog focus and contrast fixes, measured DOM content loaded at **17 / 23 / 23 ms** and the visible Agents table at **152 / 166 / 166 ms**. Browser JavaScript heap ranged from **5,618,720 to 19,975,372 bytes** across the five navigations. CDP reported **30.42 ms** cumulative layout time. The built entrypoint measured **445.65 kB** minified and **140.51 kB** gzip.

## Reproduction

The original loopback benchmark used Windows Python 3.14.5. The completion runs used the isolated Python 3.12 environment from `backend/`:

```powershell
$env:PYTHONDONTWRITEBYTECODE='1'
$env:ENVIRONMENT='test'
$env:PYTHONPATH=(Join-Path (Get-Location) 'tests')
.\.venv-phase16\env\Scripts\python.exe -m fixtures.FIXTURE_phase16_benchmark --latency-only
.\.venv-phase16\env\Scripts\python.exe -m fixtures.FIXTURE_phase16_benchmark
```

The production bundle and browser profile ran from `frontend/`:

```powershell
npm --ignore-scripts run build
$env:AGENTSHIELD_QA_BROWSER_CHANNEL='msedge'
npm --ignore-scripts run test:e2e:qa -- --reporter line
```
