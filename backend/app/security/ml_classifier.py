"""Optional offline ONNX classifier with authenticated artifacts and bounded inference."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import math
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, TypedDict

from app.core.config import settings

if TYPE_CHECKING:
    from onnxruntime import InferenceSession
    from tokenizers import Tokenizer


class ClassifierStatus(TypedDict):
    ml_available: bool
    model_version: str


_MAX_TOKENS = 512
_FILES = {"model.onnx": 768 * 1024 * 1024, "tokenizer.json": 16 * 1024 * 1024}


@dataclass
class ClassifierResult:
    score_safe: float
    score_injection: float
    label: str
    confidence: float
    model_version: str
    inference_ms: float


@dataclass
class ClassifierState:
    ml_available: bool = False
    model_version: str = "unavailable"
    session: InferenceSession | None = None
    tokenizer: Tokenizer | None = None
    slots: asyncio.BoundedSemaphore | None = None


_state = ClassifierState()


def _verified_artifact(path: Path, expected: str, limit: int) -> bytes:
    with path.open("rb") as source:
        content = source.read(limit + 1)
    if not content or len(content) > limit or not hmac.compare_digest(hashlib.sha256(content).hexdigest(), expected):
        raise ValueError("Classifier artifact failed size or integrity verification")
    return content


def initialize_classifier() -> None:
    """Load exact local bytes once during startup when the classifier is enabled."""
    revision = settings.ML_CLASSIFIER_REVISION
    manifest = settings.ML_CLASSIFIER_FILE_SHA256
    if revision is None or not re.fullmatch(r"[0-9a-f]{40}", revision) or set(manifest) != set(_FILES) or any(
        not re.fullmatch(r"[0-9a-f]{64}", digest) for digest in manifest.values()
    ):
        raise ValueError("Classifier requires an immutable revision and a complete SHA-256 manifest")

    root = Path(settings.MODEL_CACHE_DIR) / revision
    model = _verified_artifact(root / "model.onnx", manifest["model.onnx"], _FILES["model.onnx"])
    tokenizer_data = _verified_artifact(root / "tokenizer.json", manifest["tokenizer.json"], _FILES["tokenizer.json"])

    import onnxruntime as ort
    from tokenizers import Tokenizer

    options = ort.SessionOptions()
    options.intra_op_num_threads = 2
    options.inter_op_num_threads = 1
    session = ort.InferenceSession(model, sess_options=options, providers=["CPUExecutionProvider"])
    tokenizer = Tokenizer.from_str(tokenizer_data.decode("utf-8"))
    tokenizer.enable_truncation(max_length=_MAX_TOKENS)
    tokenizer.enable_padding(pad_id=0, pad_token="[PAD]", length=_MAX_TOKENS)  # noqa: S106

    _state.session = session
    _state.tokenizer = tokenizer
    _state.model_version = f"{settings.ML_CLASSIFIER_MODEL_ID}@{revision}"
    _state.slots = asyncio.BoundedSemaphore(settings.ML_INFERENCE_MAX_CONCURRENCY)
    _state.ml_available = True


async def classify_chunk(text: str, timeout_ms: int = 500) -> ClassifierResult | None:
    if not _state.ml_available:
        return None
    slots = _state.slots
    if slots is None:
        raise RuntimeError("Classifier concurrency guard is unavailable")

    async with asyncio.timeout(timeout_ms / 1000):
        await slots.acquire()
        try:
            result = asyncio.get_running_loop().run_in_executor(None, _run_inference, text)
        except BaseException:
            slots.release()
            raise

        def complete(future: asyncio.Future[ClassifierResult]) -> None:
            slots.release()
            if not future.cancelled():
                future.exception()

        result.add_done_callback(complete)
        return await asyncio.shield(result)


def _run_inference(text: str) -> ClassifierResult:
    import numpy as np

    start = time.perf_counter()
    if _state.tokenizer is None or _state.session is None:
        raise RuntimeError("Classifier is unavailable")
    encoding = _state.tokenizer.encode(text)
    feed = {
        "input_ids": np.array([encoding.ids], dtype=np.int64),
        "attention_mask": np.array([encoding.attention_mask], dtype=np.int64),
    }
    if "token_type_ids" in {item.name for item in _state.session.get_inputs()}:
        feed["token_type_ids"] = np.zeros_like(feed["input_ids"])
    logits = tuple(float(value) for value in _state.session.run(None, feed)[0][0])
    if len(logits) != 2 or not all(math.isfinite(value) for value in logits):
        raise ValueError("Classifier returned invalid scores")
    largest = max(logits)
    safe, injection = (math.exp(value - largest) for value in logits)
    total = safe + injection
    safe, injection = safe / total, injection / total
    return ClassifierResult(safe, injection, "INJECTION" if injection > safe else "SAFE",
                            max(safe, injection), _state.model_version, (time.perf_counter() - start) * 1000)


def classifier_status() -> ClassifierStatus:
    return {"ml_available": _state.ml_available, "model_version": _state.model_version}
