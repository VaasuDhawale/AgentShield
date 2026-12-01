"""Process-local circuit breaker for requests made on one async event loop."""

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from time import monotonic


class UpstreamUnavailable(RuntimeError):
    """The upstream failed or its circuit is temporarily open."""


class CircuitBreaker:
    def __init__(self, *, clock: Callable[[], float] = monotonic) -> None:
        self._clock = clock
        self._failures = 0
        self._generation = 0
        self._retry_at: float | None = None
        self._probing = False

    def _open(self) -> None:
        self._generation += 1
        self._retry_at = self._clock() + 15

    @contextmanager
    def attempt(self) -> Iterator[None]:
        retry_at = self._retry_at
        probe = retry_at is not None
        if self._probing or (retry_at is not None and self._clock() < retry_at):
            raise UpstreamUnavailable
        self._probing = probe
        generation = self._generation
        try:
            yield
        except UpstreamUnavailable:
            if generation == self._generation:
                self._failures += 1
                if probe or self._failures >= 5:
                    self._open()
            raise
        except BaseException:
            if probe:
                # An interrupted probe leaves the state of the upstream unknown.
                self._open()
            raise
        else:
            # Requests admitted before the circuit opened cannot change its state.
            if generation == self._generation:
                self._failures = 0
                self._retry_at = None
        finally:
            if probe:
                self._probing = False
