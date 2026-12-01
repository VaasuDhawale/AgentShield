"""Train and compare frozen per-agent statistics using complete UTC hours."""

from collections import Counter, defaultdict
from datetime import datetime, timezone
from ipaddress import ip_address
from math import ceil

from fastapi import HTTPException
from sqlalchemy import select

from app.core.destinations import parse_destination
from app.models.execution import Execution
from app.schemas.intelligence import BaselineStatistic, BehaviorObservation

ALGORITHM_VERSION = 1
MINIMUM_SAMPLES = 20
MAX_EXECUTIONS = 10_000
TRAINING_DAYS = 30
_PATTERN_SIGNALS = ("tool_sequences", "destination_categories")


def utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def closed_hour() -> datetime:
    return datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)


def destination_category(destination: str | None) -> str:
    if destination is None:
        return "NO_DESTINATION"
    try:
        _, host, _ = parse_destination(destination)
    except ValueError:
        return "INVALID_DESTINATION"
    try:
        address = ip_address(host)
    except ValueError:
        return "LOCAL_HOSTNAME" if host == "localhost" or host.endswith(".localhost") or "." not in host else "DNS_NAME"
    return "PUBLIC_IP" if address.is_global else "NONPUBLIC_IP"


async def execution_sample(db, tenant_id, agent_id, start, end):
    rows = (await db.execute(select(
        Execution.created_at, Execution.session_id, Execution.tool_id, Execution.destination, Execution.execution_metadata,
    ).where(
        Execution.tenant_id == tenant_id, Execution.agent_id == agent_id,
        Execution.created_at >= start, Execution.created_at < end,
    ).order_by(Execution.created_at, Execution.id).limit(MAX_EXECUTIONS + 1))).all()
    if len(rows) > MAX_EXECUTIONS:
        raise HTTPException(422, "The evidence window exceeds the baseline execution limit")
    return rows


def _measure(rows):
    activity = Counter()
    violation_hours = defaultdict(list)
    volume = []
    destinations = Counter()
    sequences = Counter()
    prior_tools = {}
    for timestamp, session_id, tool_id, destination, metadata in rows:
        hour = utc(timestamp).replace(minute=0, second=0, microsecond=0)
        activity[hour] += 1
        metadata = metadata or {}
        violation_hours[hour].append(metadata.get("policy_violation"))
        size = metadata.get("request_bytes")
        if type(size) is int and size >= 0:
            volume.append(size)
        destinations[metadata.get("destination_category") or destination_category(destination)] += 1
        key = hour, session_id
        if tool_id:
            if key in prior_tools:
                sequences[f"{prior_tools[key]}>{tool_id}"] += 1
            prior_tools[key] = tool_id
        else:
            prior_tools.pop(key, None)
    violations = [sum(hourly) for hourly in violation_hours.values() if all(type(value) is bool for value in hourly)]
    return {
        "request_bursts": list(activity.values()), "policy_violations": violations, "data_volumes": volume,
        "tool_sequences": sequences, "destination_categories": destinations,
    }


def summarize(rows) -> dict:
    result = {}
    for signal, samples in _measure(rows).items():
        if signal in _PATTERN_SIGNALS:
            statistic = BaselineStatistic(samples=sum(samples.values()), frequencies=dict(samples))
        else:
            upper_bound = sorted(samples)[ceil(0.95 * len(samples)) - 1] if len(samples) >= MINIMUM_SAMPLES else None
            if signal == "policy_violations" and upper_bound is not None:
                upper_bound = max(1, upper_bound)
            statistic = BaselineStatistic(samples=len(samples), upper_bound=upper_bound)
        result[signal] = statistic.model_dump()
    return result


def compare(statistics, rows) -> list[BehaviorObservation]:
    observations = []
    for signal, samples in _measure(rows).items():
        baseline = BaselineStatistic.model_validate(statistics[signal])
        pattern = signal in _PATTERN_SIGNALS
        count = sum(samples.values()) if pattern else len(samples)
        unseen = sum(value for key, value in samples.items() if key not in baseline.frequencies) if pattern else 0
        observed = max(samples) if count and not pattern else None
        if baseline.samples < MINIMUM_SAMPLES:
            status = "INSUFFICIENT_BASELINE"
        elif count == 0:
            status = "INSUFFICIENT_OBSERVATIONS"
        elif unseen or (observed is not None and baseline.upper_bound is not None and observed > baseline.upper_bound):
            status = "DEVIATION"
        else:
            status = "WITHIN_BASELINE"
        observations.append(BehaviorObservation(
            signal=signal, status=status, baseline_samples=baseline.samples, observation_samples=count,
            observed=observed, upper_bound=baseline.upper_bound, unseen_patterns=unseen if status == "DEVIATION" else 0,
        ))
    return observations
