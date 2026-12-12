# App replay check (SIMULATOR replay of ATLASv2 attack captures)

Every attack capture replayed through the ingestion API with the model bundle (budget 5, alert level 91.1), fresh host state per capture. App lineage scores against the research batch scores (seed 1): the bundle's autoencoder is refit with the same seed, so small differences come from it.

| Capture | Events | Scored processes | App alerts on attack processes | Batch alerts on attack processes | App alerts on benign processes | Max abs diff | Within 1 point |
|---|---|---|---|---|---|---|---|
| h1-m1 | 1305 | 652 | 1 | 1 | 0 | 0.00 | 100.0% |
| h1-m2 | 588 | 292 | 1 | 1 | 0 | 0.00 | 100.0% |
| h1-m3 | 582 | 289 | 1 | 1 | 0 | 0.00 | 100.0% |
| h1-m4 | 548 | 275 | 2 | 2 | 0 | 0.00 | 100.0% |
| h1-m5 | 805 | 415 | 4 | 4 | 1 | 0.00 | 100.0% |
| h1-m6 | 618 | 307 | 5 | 5 | 0 | 0.00 | 100.0% |
| h1-s1 | 453 | 223 | 1 | 1 | 0 | 0.00 | 100.0% |
| h1-s2 | 620 | 308 | 1 | 1 | 0 | 0.00 | 100.0% |
| h1-s3 | 661 | 329 | 5 | 5 | 0 | 0.00 | 100.0% |
| h1-s4 | 638 | 318 | 4 | 4 | 0 | 0.00 | 100.0% |
| h2-m1 | 806 | 430 | 0 | 0 | 3 | 0.00 | 100.0% |
| h2-m2 | 968 | 497 | 0 | 0 | 2 | 0.00 | 100.0% |
| h2-m3 | 483 | 239 | 0 | 0 | 0 | 0.00 | 100.0% |
| h2-m4 | 579 | 286 | 0 | 0 | 0 | 0.00 | 100.0% |
| h2-m5 | 556 | 275 | 0 | 0 | 0 | 0.00 | 100.0% |
| h2-m6 | 575 | 284 | 0 | 0 | 0 | 0.00 | 100.0% |
