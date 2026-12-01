"""Measure the phase 16 HTTP fixture using real loopback sockets and SQLite."""

import argparse
import asyncio
import json
import math
import socket
import tracemalloc
from collections import Counter
from contextlib import AsyncExitStack, suppress
from time import perf_counter

import httpx
import uvicorn
from fixtures.FIXTURE_phase16_server import (
    FIXTURE_AGENT_SECRETS,
    FIXTURE_CALLBACK,
    create_fixture_app,
)

REQUESTS_PER_CASE = 24
ACTIVE_CLIENTS = 8
IDLE_SECONDS = 6


async def login(client: httpx.AsyncClient, account: str) -> dict:
    start = await client.get("/v1/auth/login", params={"redirect_uri": FIXTURE_CALLBACK})
    callback = await client.post("/v1/auth/callback", json={"code": f"fixture-phase16-{account}",
                                                            "state": start.raise_for_status().json()["state"]})
    return callback.raise_for_status().json()


def percentiles(values: list[float]) -> dict[str, float]:
    ordered = sorted(values)
    return {f"p{p}_ms": round(ordered[math.ceil(len(ordered) * p / 100) - 1], 3) for p in (50, 95, 99)}


async def metric(client: httpx.AsyncClient) -> tuple[int, float]:
    result = (await client.get("/metrics")).raise_for_status()
    lines = dict(line.split() for line in result.text.splitlines() if line.startswith((
        "agentshield_database_latency_seconds_count ", "agentshield_database_latency_seconds_sum ",
    )))
    return int(lines["agentshield_database_latency_seconds_count"]), float(lines["agentshield_database_latency_seconds_sum"])


async def run_workload(name, clients, method, endpoint, expected, **options) -> dict:
    async def request(client: httpx.AsyncClient) -> tuple[int, float]:
        started = perf_counter()
        reply = await client.request(method, endpoint, **options)
        return reply.status_code, (perf_counter() - started) * 1000

    warmup = await request(clients[0])
    if warmup[0] != expected:
        raise RuntimeError(f"{name} warmup returned HTTP {warmup[0]}")
    statuses = Counter()
    times = []
    begin = perf_counter()
    for offset in range(0, REQUESTS_PER_CASE, ACTIVE_CLIENTS):
        batch = await asyncio.gather(*(request(clients[i % len(clients)])
                                       for i in range(offset, min(offset + ACTIVE_CLIENTS, REQUESTS_PER_CASE))))
        statuses.update(status for status, _ in batch)
        times.extend(duration for _, duration in batch)
    return {"sample_count": len(times), "statuses": dict(statuses), "expected": expected,
            "requests_per_second": round(len(times) / (perf_counter() - begin), 2), **percentiles(times)}


async def benchmark(base: str) -> dict:
    async with AsyncExitStack() as stack:
        client = await stack.enter_async_context(httpx.AsyncClient(base_url=base, trust_env=False, timeout=10))
        ready = await client.get("/health/ready")
        owner = await login(client, "admin")
        users, agents = [], []
        for index, secret in enumerate(FIXTURE_AGENT_SECRETS):
            viewer = await stack.enter_async_context(httpx.AsyncClient(base_url=base, trust_env=False, timeout=10))
            await login(viewer, f"viewer-{index}")
            users.append(viewer)
            agent = await stack.enter_async_context(httpx.AsyncClient(base_url=base, trust_env=False, timeout=10, headers={
                "Authorization": f"Bearer ash_live_phase16qa{index}_{secret}",
                "X-Tenant-ID": owner["active_tenant_id"],
            }))
            agents.append(agent)

        async with client.stream("GET", "/api/v1/events/stream") as feed:
            feed.raise_for_status()
            started = asyncio.Event()

            async def read_stream() -> None:
                async for line in feed.aiter_lines():
                    if line.startswith("event:"):
                        started.set()

            reader = asyncio.create_task(read_stream())
            try:
                await asyncio.wait_for(started.wait(), timeout=5)
                idle_before, _ = await metric(client)
                await asyncio.sleep(IDLE_SECONDS)
                if reader.done():
                    reader.result()
                    raise RuntimeError("Idle stream ended before sampling finished")
                idle_after, _ = await metric(client)
            finally:
                reader.cancel()
                with suppress(asyncio.CancelledError):
                    await reader
        before_count, before_time = await metric(client)
        reads = await run_workload("user reads", users, "GET", "/v1/tenants/current", 200)
        heartbeat = await run_workload("agent heartbeats", agents, "POST", "/api/v1/agents/self/heartbeat", 200)
        ingestion = await run_workload("agent event ingestion", agents, "POST", "/api/v1/agents/self/events", 201,
                                       json={"kind": "COMPLETED"})
        await asyncio.sleep(0.1)
        after_count, after_time = await metric(client)
        query_count = after_count - before_count
        return {"readiness_status": ready.status_code,
                "readiness_dependencies": {name: data["status"] for name, data in ready.json()["dependencies"].items()},
                "concurrency": ACTIVE_CLIENTS, "identities_per_case": 4, "user_reads": reads,
                "agent_heartbeats": heartbeat, "agent_event_ingestion": ingestion,
                "database_statements": query_count,
                "database_statement_mean_ms": round((after_time - before_time) * 1000 / query_count, 3),
                "idle_stream_seconds": IDLE_SECONDS, "idle_stream_queries": idle_after - idle_before}


async def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--latency-only", action="store_true", help="Measure latency with tracemalloc disabled")
    options = parser.parse_args()
    if not options.latency_only:
        tracemalloc.start()
    database_errors: Counter[str] = Counter()
    fixture = create_fixture_app(database_errors=database_errors)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(fixture, access_log=False, log_level="warning"))
        task = asyncio.create_task(server.serve(sockets=[listener]))
        try:
            async with asyncio.timeout(10):
                while not server.started:
                    if task.done():
                        task.result()
                        raise RuntimeError("Fixture server did not start")
                    await asyncio.sleep(0.01)
            outcome = await benchmark(f"http://127.0.0.1:{port}")
        finally:
            server.should_exit = True
            await task
    outcome["database_errors"] = dict(database_errors)
    outcome["process_python_allocations_bytes"] = None
    if not options.latency_only:
        current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        outcome["process_python_allocations_bytes"] = {"current": current, "peak": peak}
    print(json.dumps(outcome, indent=2))
    if any(case["statuses"] != {case["expected"]: case["sample_count"]} for case in (
        outcome["user_reads"], outcome["agent_heartbeats"], outcome["agent_event_ingestion"],
    )):
        raise SystemExit(1)


if __name__ == "__main__":
    asyncio.run(main())
