"""Structured JSON logging configuration for AgentShield.

Outputs machine-parsable JSON logs with request correlation IDs, tenant contexts,
and automated masking of sensitive attributes.
"""

import json
import logging
import re
import sys
from datetime import datetime, timezone
from typing import Any, Dict


class JSONLogFormatter(logging.Formatter):
    """Formats log records as structured, single-line JSON objects."""

    REDACTED_KEYS = {
        "password",
        "secret",
        "token",
        "authorization",
        "access_token",
        "refresh_token",
        "api_key",
        "client_secret",
        "private_key",
        "cookie",
        "set_cookie",
        "csrf_token",
        "session_id",
        "email",
        "full_name",
        "phone",
        "credential",
        "client_ip",
    }
    SENSITIVE_TEXT = re.compile(
        r"(?i)\b(?:bearer\s+[^\s,;]+|ash_live_[a-z0-9_]+|"
        r"(?:password|secret|token|api[_-]?key|session[_-]?id)\s*[:=]\s*[^\s,;]+|"
        r"(?:postgres(?:ql)?|redis)(?:\+[a-z0-9]+)?s?://[^\s]+|"
        r"[A-Z0-9_.%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)"
    )

    def _sanitize(self, value: Any) -> Any:
        if isinstance(value, dict):
            return {key: "[REDACTED]" if str(key).lower().replace("-", "_") in self.REDACTED_KEYS
                    else self._sanitize(item) for key, item in value.items()}
        if isinstance(value, (tuple, list)):
            return [self._sanitize(item) for item in value]
        if isinstance(value, str):
            return self.SENSITIVE_TEXT.sub("[REDACTED]", value)
        return value

    def format(self, record: logging.LogRecord) -> str:
        # Base log data
        log_entry: Dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": self._sanitize(record.getMessage()),
            "module": record.module,
            "line": record.lineno,
        }

        # Request context attributes injected by middleware
        for attr in ("correlation_id", "request_id", "tenant_id", "user_id", "agent_id"):
            val = getattr(record, attr, None)
            if val:
                log_entry[attr] = self._sanitize(val)

        # Handle exception information safely
        if record.exc_info and record.exc_info[0] is not None:
            log_entry["exception"] = record.exc_info[0].__name__

        # Sanitize any structured extra fields
        if hasattr(record, "extra_fields") and isinstance(record.extra_fields, dict):
            log_entry["data"] = self._sanitize(record.extra_fields)

        return json.dumps(log_entry, default=str)


def setup_logging(log_level: str = "INFO") -> logging.Logger:
    """Configures root logger with JSONLogFormatter."""
    root_logger = logging.getLogger("agentshield")
    numeric_level = getattr(logging, log_level.upper(), logging.INFO)
    root_logger.setLevel(numeric_level)

    # Avoid duplicate handlers if setup is called multiple times
    if not root_logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(JSONLogFormatter())
        root_logger.addHandler(handler)
        root_logger.propagate = False

    return root_logger


logger = setup_logging()
