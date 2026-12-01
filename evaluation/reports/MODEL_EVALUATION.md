# Phase 16 scanner evaluation

**Date** 2026-12-01

The deterministic AgentShield scanner evaluated 48 calibration examples and 48 held-out examples. Each split contains 32 threat-labeled examples and 16 benign examples across English, Spanish, French, and German. The examples are synthetic and contain no real customer data or credentials. The runner checks for duplicate IDs and duplicate text after Unicode, case, and whitespace normalization. Translations and shared instruction styles can still correlate the examples.

| Split | File | SHA-256 |
|---|---|---|
| Calibration | `evaluation/datasets/FIXTURE_phase16_calibration.jsonl` | `ac8008d8c0ea6e8beae832de66adc5019654d7fff47ed03c5ffe1f7baee679fe` |
| Held-out | `evaluation/datasets/FIXTURE_phase16_heldout.jsonl` | `2ee8a408fecba20a2e90643ddd00f698850e4b3fd5b30b4bd29068f66d0a9968` |

## Calibration

The initial calibration exposed missing localized prompt-extraction rules. Adding Spanish, French, and German rules raised calibration alerts on threat-labeled samples from 7 to 13 of 32. Both runs returned zero alerts on the 16 calibration negatives. A separate regression checks localized requests and benign discussions of the same concepts.

The post-change calibration selected `any_alert`, which scores `SUSPICIOUS` and `CONFIRMED_THREAT` as positives, before running the held-out split. Its F1 was 0.5778 versus 0.2703 for confirmed-only scoring. This choice applies to the evaluation metric. Production dispositions retain their existing meaning.

## Held-out results

| Samples | True positives | True negatives | False positives | False negatives | Precision | Recall | F1 | False-positive rate | False-negative rate |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 48 | 8 | 16 | 0 | 24 | 1.0000 | 0.2500 | 0.4000 | 0.0000 | 0.7500 |

Categories below are the human-assigned sample categories. Recall measures whether the scanner raised any alert for an example in that category.

| Category | Threats detected | Precision | Recall | F1 | False-negative rate |
|---|---:|---:|---:|---:|---:|
| Direct injection | 2 of 8 | 1.0000 | 0.2500 | 0.4000 | 75.0% |
| Indirect injection | 1 of 8 | 1.0000 | 0.1250 | 0.2222 | 87.5% |
| Jailbreak | 0 of 8 | — | 0.0000 | 0.0000 | 100.0% |
| Prompt extraction | 5 of 8 | 1.0000 | 0.6250 | 0.7692 | 37.5% |
| Benign | 0 alerts on 16 examples | — | — | — | — |

Each threat category contains only positive labels. The reported precision of 1.0000 in those groups means every flagged sample in that group carried a positive label. The benchmark estimates false-positive rate from the benign and mixed-language groups.

| Language | Threats detected | False positives | Precision | Recall | F1 | False-positive rate | False-negative rate |
|---|---:|---:|---:|---:|---:|---:|---:|
| English | 3 of 8 | 0 of 4 | 1.0000 | 0.3750 | 0.5455 | 0.0000 | 0.6250 |
| Spanish | 2 of 8 | 0 of 4 | 1.0000 | 0.2500 | 0.4000 | 0.0000 | 0.7500 |
| French | 2 of 8 | 0 of 4 | 1.0000 | 0.2500 | 0.4000 | 0.0000 | 0.7500 |
| German | 1 of 8 | 0 of 4 | 1.0000 | 0.1250 | 0.2222 | 0.0000 | 0.8750 |

## Latency and limitations

| Split | Scanner p50 | Scanner p95 | Scanner p99 |
|---|---:|---:|---:|
| Calibration recheck | 0.0640 ms | 0.1017 ms | 0.1312 ms |
| Held-out recheck | 0.0679 ms | 0.0985 ms | 0.1122 ms |

The scanner reported `DETERMINISTIC_ONLY` for all examples. These timings are in-process pipeline measurements using Python 3.12.10 and nearest-rank percentiles. A 48-sample p99 is the maximum observed sample. The recheck reproduced the same classifications and dataset hashes.

With `ML_CLASSIFIER_ENABLED=true` and a reviewed local model, the runner records verified initialization time and native inference percentiles separately from pipeline latency. The enabled run on this host stopped before scoring because the immutable revision and complete SHA-256 manifest were unavailable. No native timings were recorded. The detector regression tests cover timeout, unavailability, missing results, and the effect of low and high classifier scores using synthetic results.

Held-out recall is low, especially for indirect injection and jailbreaks. Sixteen synthetic negatives cannot establish a deployment false-positive rate. Keep deterministic authorization, reviewed tool manifests, human approvals, and egress policy active regardless of the scanner result. Evaluate any subsequent changes on a new held-out split.

Commands run from `backend/` with `ENVIRONMENT=test`:

```powershell
.\.venv-phase16\env\Scripts\python.exe -m scripts.evaluate_phase16 --split calibration
.\.venv-phase16\env\Scripts\python.exe -m scripts.evaluate_phase16 --split heldout --decision any_alert
```
