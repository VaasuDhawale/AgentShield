"""Streaming output DLP buffer — prevents sensitive content from reaching clients.

For strict DLP policies, LLM/MCP streaming output must be buffered and scanned
before forwarding to the client. This module provides a chunk accumulator that:

  1. Holds chunks until the caller signals the end of the stream.
  2. Scans during accumulation to detect blocking findings early.
  3. Applies transformations to the full message before releasing it.
  4. Blocks if the buffer limit is exceeded.

This is a synchronous building-block; async wrappers call it per-chunk.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from typing import List, Tuple

from app.schemas.dlp import (
    DLPAction,
    DLPFinding,
    DLPScanStatus,
    ScanTargetType,
)
from app.security.dlp.actions import redact_text
from app.security.dlp.engine import run_dlp_scan
from app.security.dlp.policies import get_default_policy_rules

logger = logging.getLogger(__name__)

# Minimum characters to accumulate before scanning (avoids per-token overhead)
DEFAULT_BUFFER_WINDOW = 200
# Maximum buffered message length
MAX_BUFFER_SIZE = 50_000


@dataclass
class StreamingDLPBuffer:
    """Accumulates streaming output for DLP inspection before release.

    Usage:
        buf = StreamingDLPBuffer(tenant_id=..., target_type=ScanTargetType.LLM_RESPONSE)
        for chunk in stream:
            released, blocked = buf.add_chunk(chunk)
            if blocked:
                # Terminate stream — sensitive content detected with BLOCK action
                break
            if released:
                send_to_client(released)
        # At stream end, flush remaining
        final, blocked = buf.flush()
        if not blocked:
            send_to_client(final)
    """

    tenant_id: uuid.UUID = field(default_factory=uuid.uuid4)
    target_type: ScanTargetType = ScanTargetType.LLM_RESPONSE
    buffer_window: int = DEFAULT_BUFFER_WINDOW
    enabled: bool = True
    _buffer: str = field(default="", repr=False)
    _released_total: int = field(default=0, repr=False)
    _all_findings: List[DLPFinding] = field(default_factory=list, repr=False)
    _blocked: bool = field(default=False, init=False, repr=False)
    _next_scan_size: int = field(default=0, init=False, repr=False)

    def add_chunk(self, chunk: str) -> Tuple[str, bool]:
        """Add a chunk to the buffer.

        Returns:
            (released_text, is_blocked)
            - released_text: safe content to send to the client (may be empty string)
            - is_blocked: True if a BLOCK action was triggered (stream must terminate)
        """
        if self._blocked:
            return "", True
        if not self.enabled:
            return chunk, False

        buffered_size = len(self._buffer) + len(chunk)
        if buffered_size > MAX_BUFFER_SIZE:
            logger.warning("Streaming DLP buffer limit reached; blocking content")
            return self._block()

        self._buffer += chunk
        if buffered_size >= max(1, self.buffer_window, self._next_scan_size):
            # Limit repeated scans of growing buffers while still checking for early blocks.
            self._next_scan_size = buffered_size * 2
            return self._inspect(complete=False)

        return "", False

    def flush(self) -> Tuple[str, bool]:
        """Flush remaining buffer at stream end.

        Returns:
            (released_text, is_blocked)
        """
        if self._blocked:
            return "", True
        if not self._buffer:
            return "", False

        return self._inspect(complete=True)

    def _inspect(self, *, complete: bool) -> Tuple[str, bool]:
        try:
            result = run_dlp_scan(
                text=self._buffer,
                tenant_id=self.tenant_id,
                target_type=self.target_type,
                policy_rules=get_default_policy_rules(),
            )
            if result.status == DLPScanStatus.ERROR_FAIL_CLOSED or result.action_taken in (
                DLPAction.BLOCK,
                DLPAction.REQUIRE_APPROVAL,
            ):
                self._all_findings.extend(result.findings)
                logger.warning("Streaming DLP policy blocked content")
                return self._block()

            if not complete:
                return "", False

            released = redact_text(self._buffer, result.findings)
        except Exception:  # noqa: BLE001
            logger.error("Streaming DLP inspection failed; blocking content")
            return self._block()

        self._all_findings.extend(result.findings)
        self._buffer = ""
        self._next_scan_size = 0
        self._released_total += len(released)
        return released, False

    def _block(self) -> Tuple[str, bool]:
        self._buffer = ""
        self._blocked = True
        return "", True

    @property
    def findings(self) -> List[DLPFinding]:
        """All findings accumulated during the stream."""
        return list(self._all_findings)

    @property
    def total_released(self) -> int:
        return self._released_total
