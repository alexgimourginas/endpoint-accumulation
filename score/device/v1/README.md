# Device model v1 (prior composite model, cited in the paper)

The previously published composite endpoint model, ported unchanged as the v1 chain baseline.

## Source

- Source repository withheld for double-blind review.
- Ported: `endpoint_model.py`, `test_scoring_sanity.py`, `measure_latency.py`, and the trained model files in `models/` (`autoencoder_model.keras`, `syscall_vocab.json`)
- Not ported: the synthetic event generators, `evaluate_layers.py`, `rerun_layer_evaluation.py`, `device_autoEN.py`

## What changed

Scoring logic is exactly as published. Only imports and paths changed, plus the usage comments:

- Package imports (`from score.device.v1 import endpoint_model`) replace the `sys.path` inserts.
- `paths.py` holds every location. Model files sit in `models/` in the repo.
- The synthetic JSON events the scripts read live under `DATA_DIR/prior-model-v1/synthetic_events/`, not in Git. `measure_latency.py` took their paths from `evaluate_layers.py`; it now reads the same paths from `paths.py`.
- Line endings converted from CRLF to LF.

## Run

From the repo root, with `DATA_DIR` set in `.env`:

```
python -m score.device.v1.test_scoring_sanity
python -m score.device.v1.measure_latency
python -m score.device.v1.endpoint_model --input <DATA_DIR>/prior-model-v1/synthetic_events/synthetic_deviceAttack_scenarios.json
```

Layer 2 needs TensorFlow (`requirements.txt` in this folder). Without it the model prints that anomaly scoring is disabled and Layer 2 scores 0.
