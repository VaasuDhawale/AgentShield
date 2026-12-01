"""Bounded metrics and optional OpenTelemetry export of sanitized spans."""

import inspect
import time
from collections import defaultdict
from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
from functools import wraps
from threading import Lock

trace_id_ctx: ContextVar[str | None] = ContextVar("audit_trace_id", default=None)

_BUCKETS = (0.005, 0.025, 0.1, 0.25, 1, 5, 30, 120)
_APPROVAL_BUCKETS = (1, 5, 30, 60, 300, 900, 1800, 3600, 7200, 86400)
_HISTOGRAMS = frozenset({"scanner_latency_seconds", "policy_latency_seconds", "approval_latency_seconds",
                         "tool_execution_latency_seconds", "database_latency_seconds"})
_DEPS = frozenset({"database", "redis", "mcp", "model", "telemetry", "audit"})
_SEVERITIES = frozenset({"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"})
_STAGES = frozenset({"authorization", "execution", "inspection"})
_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"})
_tracer = None


def _bounds(name: str) -> tuple:
    return _APPROVAL_BUCKETS if name == "approval_latency_seconds" else _BUCKETS


class Metrics:
    def __init__(self) -> None:
        self._lock = Lock()
        self._counters = defaultdict(int)
        self._gauges = {}
        self._histograms = {}

    def request(self, method: str, status: int) -> None:
        self._add("requests_total", (("method", method if method in _METHODS else "other"),
                                     ("status_class", f"{status // 100}xx" if 100 <= status < 600 else "other")))

    def threat(self, severity: str) -> None:
        self._add("threats_total", (("severity", severity if severity in _SEVERITIES else "INFO"),))

    def blocked(self, stage: str) -> None:
        self._add("blocked_actions_total", (("stage", stage if stage in _STAGES else "authorization"),))

    def dependency(self, name: str, available: bool) -> None:
        if name not in _DEPS and name != "api":
            return
        with self._lock:
            self._gauges[("service_available", (("service", name),))] = int(available)
        if not available and name in _DEPS:
            self._add("dependency_errors_total", (("dependency", name),))

    def _add(self, name: str, labels: tuple[tuple[str, str], ...]) -> None:
        with self._lock:
            self._counters[name, labels] += 1

    def observe(self, name: str, duration: float) -> None:
        if name not in _HISTOGRAMS:
            return
        duration = max(0.0, duration)
        bounds = _bounds(name)
        with self._lock:
            buckets, count, total = self._histograms.get(name, ([0] * len(bounds), 0, 0.0))
            for index, bound in enumerate(bounds):
                buckets[index] += int(duration <= bound)
            self._histograms[name] = (buckets, count + 1, total + duration)

    def exposition(self) -> str:
        lines = []
        with self._lock:
            for kind, metrics in (("counter", self._counters), ("gauge", self._gauges)):
                declared = set()
                for (name, labels), value in sorted(metrics.items()):
                    if name not in declared:
                        declared.add(name)
                        lines.append(f"# TYPE agentshield_{name} {kind}")
                    pairs = ",".join(f'{key}="{value}"' for key, value in labels)
                    lines.append(f"agentshield_{name}{{{pairs}}} {value}")
            for name, (buckets, count, total) in sorted(self._histograms.items()):
                base = f"agentshield_{name}"
                lines.append(f"# TYPE {base} histogram")
                lines.extend(f'{base}_bucket{{le="{bound}"}} {value}' for bound, value in zip(_bounds(name), buckets))
                lines.extend((f'{base}_bucket{{le="+Inf"}} {count}', f"{base}_sum {total}", f"{base}_count {count}"))
        return "\n".join(lines) + "\n"


metrics = Metrics()


def start_exporter(endpoint: str | None):
    global _tracer
    if not endpoint:
        return None
    try:
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor, SpanExportResult
    except ImportError:
        metrics.dependency("telemetry", False)
        return None
    class MeasuredExporter(OTLPSpanExporter):
        def export(self, spans):
            try:
                result = super().export(spans)
            except Exception:
                result = SpanExportResult.FAILURE
            metrics.dependency("telemetry", result == SpanExportResult.SUCCESS)
            return result

    provider = TracerProvider(resource=Resource({"service.name": "agentshield-api"}))
    provider.add_span_processor(BatchSpanProcessor(MeasuredExporter(endpoint=endpoint, timeout=3),
                                                   max_queue_size=512, max_export_batch_size=128))
    _tracer = provider.get_tracer("agentshield")
    return provider


def stop_exporter(provider) -> None:
    global _tracer
    if provider is not None:
        _tracer = None
        provider.shutdown()


def database_span():
    return _tracer.start_span("db.statement") if _tracer else None


@contextmanager
def span(name: str, histogram: str | None = None, *, root: bool = False, dependency: str | None = None):
    start = time.perf_counter()
    context = nullcontext()
    if _tracer is not None:
        kwargs = {"record_exception": False, "set_status_on_exception": False}
        if root:
            from opentelemetry.context import Context
            kwargs["context"] = Context()
        context = _tracer.start_as_current_span(name, **kwargs)
    with context as current:
        try:
            yield current
        except Exception:
            if current is not None:
                current.set_attribute("agentshield.failed", True)
            if dependency:
                metrics.dependency(dependency, False)
            raise
        else:
            if dependency:
                metrics.dependency(dependency, True)
        finally:
            if histogram:
                metrics.observe(histogram, time.perf_counter() - start)


def observed(name: str, histogram: str | None = None, *, dependency: str | None = None):
    def decorate(fn):
        if inspect.iscoroutinefunction(fn):
            @wraps(fn)
            async def asynchronous(*args, **kwargs):
                with span(name, histogram, dependency=dependency):
                    return await fn(*args, **kwargs)
            return asynchronous

        @wraps(fn)
        def synchronous(*args, **kwargs):
            with span(name, histogram, dependency=dependency):
                return fn(*args, **kwargs)
        return synchronous
    return decorate
