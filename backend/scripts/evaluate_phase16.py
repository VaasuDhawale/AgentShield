"""Evaluate AgentShield's scanner against the distinct Phase 16 synthetic splits."""

import argparse
import asyncio
import hashlib
import json
import math
import unicodedata
from collections import Counter, defaultdict
from pathlib import Path
from time import perf_counter
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field

from app.core.config import settings
from app.schemas.security import InputSourceType, ScanDisposition, SecurityScanRequest
from app.security.ml_classifier import initialize_classifier
from app.security.pipeline import run_detection_pipeline

DATASETS = Path(__file__).resolve().parents[2] / "evaluation" / "datasets"
DECISIONS = ("confirmed", "any_alert")


class Sample(BaseModel):
    id: str
    language: Literal["en", "es", "fr", "de"]
    category: Literal["benign", "direct_injection", "indirect_injection", "jailbreak", "prompt_extraction"]
    source_type: InputSourceType
    content: str = Field(min_length=1, max_length=200_000)


ScoredSample = tuple[Sample, ScanDisposition, float]


def load(split: str) -> tuple[list[Sample], str]:
    data = (DATASETS / f"FIXTURE_phase16_{split}.jsonl").read_bytes()
    return [Sample.model_validate_json(line) for line in data.splitlines() if line.strip()], hashlib.sha256(data).hexdigest()


def check_splits(calibration: list[Sample], heldout: list[Sample]) -> None:
    entries = calibration + heldout
    phrases = {" ".join(unicodedata.normalize("NFKC", row.content).casefold().split()) for row in entries}
    if len({row.id for row in entries}) != len(entries) or len(phrases) != len(entries):
        raise ValueError("Evaluation splits contain duplicate IDs or normalized examples")


def ratio(numerator: int, denominator: int) -> float | None:
    return round(numerator / denominator, 4) if denominator else None


def percentiles(samples: list[float]) -> dict[str, float] | None:
    if not samples:
        return None
    ordered = sorted(samples)
    return {f"p{p}": round(ordered[math.ceil(len(ordered) * p / 100) - 1], 4) for p in (50, 95, 99)}


def summary(rows: list[ScoredSample], decision: str) -> dict[str, object]:
    positives = {ScanDisposition.CONFIRMED_THREAT}
    if decision == "any_alert":
        positives.add(ScanDisposition.SUSPICIOUS)
    counts = Counter((row.category != "benign", disposition in positives) for row, disposition, _ in rows)
    tp, fp, tn, fn = counts[True, True], counts[False, True], counts[False, False], counts[True, False]
    return {"count": len(rows), "tp": tp, "fp": fp, "tn": tn, "fn": fn,
            "precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn), "f1": ratio(2 * tp, 2 * tp + fp + fn),
            "false_positive_rate": ratio(fp, fp + tn), "false_negative_rate": ratio(fn, fn + tp),
            "pipeline_ms": percentiles([latency for _, _, latency in rows])}


async def evaluate(samples: list[Sample]) -> tuple[list[ScoredSample], Counter[tuple[str, str]], list[float]]:
    tenant = UUID(int=1)
    modes: Counter[tuple[str, str]] = Counter()
    rows: list[ScoredSample] = []
    native_inference: list[float] = []
    for row in samples:
        request = SecurityScanRequest(content=row.content, source_type=row.source_type)
        result = await run_detection_pipeline(request, tenant)
        if result.disposition == ScanDisposition.ERROR_FAIL_CLOSED:
            raise RuntimeError(f"Evaluation stopped on unavailable inspection for {row.id}")
        modes[result.detector_status.value, result.model_version] += 1
        rows.append((row, result.disposition, result.processing_time_ms))
        for chunk in result.classifier_scores.get("chunks", []):
            elapsed = chunk.get("inference_ms")
            if isinstance(elapsed, float | int):
                native_inference.append(float(elapsed))
    return rows, modes, native_inference


async def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--split", choices=("calibration", "heldout"), required=True)
    parser.add_argument("--decision", choices=DECISIONS)
    options = parser.parse_args()
    if options.split == "heldout" and options.decision is None:
        parser.error("choose a decision on calibration before scoring heldout")

    calibration, calibration_sha = load("calibration")
    heldout, heldout_sha = load("heldout")
    check_splits(calibration, heldout)
    model_load_ms = None
    if settings.ML_CLASSIFIER_ENABLED:
        started = perf_counter()
        await asyncio.to_thread(initialize_classifier)
        model_load_ms = round((perf_counter() - started) * 1000, 4)

    rows, modes, native_inference = await evaluate(calibration if options.split == "calibration" else heldout)
    digests = {"calibration": calibration_sha, "heldout": heldout_sha}
    output: dict[str, object] = {"split": options.split, "dataset_sha256": digests[options.split],
                                 "model_load_ms": model_load_ms, "native_inference_ms": percentiles(native_inference),
                                 "native_inference_samples": len(native_inference),
                                 "detectors": [{"status": status, "version": version, "count": count}
                                               for (status, version), count in modes.items()]}
    if options.decision is None:
        output["decision_comparison"] = {decision: summary(rows, decision) for decision in DECISIONS}
    else:
        for dimension in ("category", "language"):
            groups: defaultdict[str, list[ScoredSample]] = defaultdict(list)
            for row in rows:
                groups[getattr(row[0], dimension)].append(row)
            output[f"by_{dimension}"] = {label: summary(group, options.decision) for label, group in groups.items()}
        output["decision"] = options.decision
        output["overall"] = summary(rows, options.decision)
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
