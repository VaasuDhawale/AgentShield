"""DLP sub-package — Data Loss Prevention detection engine.

Architecture:
  - Built-in regex recognizers run standalone (no external dependencies)
  - Presidio NLP engine used when presidio_analyzer is installed (graceful fallback)
  - All detected values are fingerprinted with SHA-256; raw secrets are NEVER stored or logged
"""

import logging

logger = logging.getLogger(__name__)

# Check Presidio availability at import time (non-fatal)
_PRESIDIO_AVAILABLE = False
try:
    import presidio_analyzer  # noqa: F401
    _PRESIDIO_AVAILABLE = True
except ImportError:
    pass

if not _PRESIDIO_AVAILABLE:
    logger.info("Presidio not installed — DLP runs with built-in recognizers only")
