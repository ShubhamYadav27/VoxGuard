# Evaluation Datasets

This directory contains the bundled synthetic benchmark used by the independent CLI evaluator (`voxguard eval`, implemented in `src/voxguard/modules/evaluation/harness.py`):

- **`synthetic_v1.jsonl`:** 25 synthetic speaker-diarized financial voice conversations (20 positive calls, 5 negative calls, 21 gold violations across `VG-DET-001`..`007` and `VG-SEM-001`..`007`, and 5 expected HITL escalations), designed for offline pipeline smoke testing and regression verification.
- **`adversarial_v1.jsonl`:** 30 held-out adversarial and out-of-sample synthetic conversations (23 positive calls across prompt injections, paraphrased violations, multi-turn reversals, indirect coercion, contextual PII, and mixed hybrid cases; 7 benign near-miss negative calls; 26 gold violations; and 7 expected HITL escalations), authored without rule tuning.
- **`holdout_v1.jsonl`:** 16 newly constructed multi-label synthetic conversations (12 positive including explicit dual-label overlap cases `VG-HOLD-010`..`014`, 4 benign near-miss negative calls, 17 gold violations, 4 expected HITL escalations). **Provenance & Independence Limitation:** authored in-repo against the documented `DEFAULT_SEMANTIC_POLICIES` / deterministic rule taxonomy rather than sampled from blind real production call transcripts; should be treated as a clean uncopied multi-label regression suite rather than a statistically independent external holdout.
- **`adjudication_report.md`:** Preserved false-positive adjudication covering all 7 FPs from the full-batch live Gemini runs (`synthetic_v1.jsonl` + `adversarial_v1.jsonl`).

## Usage
```powershell
uv run --no-sync voxguard eval
uv run --no-sync voxguard eval --stratified
uv run --no-sync voxguard eval --dataset eval_datasets/adversarial_v1.jsonl
uv run --no-sync voxguard eval --dataset eval_datasets/holdout_v1.jsonl
```

## Scope & Limitations
- Runs offline using `LOCAL_FALLBACK` by default (`--provider openai|gemini` is opt-in with configured credentials).
- None of `synthetic_v1.jsonl`, `adversarial_v1.jsonl`, or `holdout_v1.jsonl` substitutes for blind real-world production call sampling; synthetic authorship means taxonomy boundaries and phrasing distributions reflect authored test construction.
- Full-batch live LLM runs may encounter transient upstream errors (`503 UNAVAILABLE`, timeouts, or free-tier `429 RESOURCE_EXHAUSTED`); both fallback and opt-in live results are reported transparently.
