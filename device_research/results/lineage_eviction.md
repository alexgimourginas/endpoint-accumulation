# Streaming lineage eviction

Limits (config/device.yaml, lineage.online): exit grace 122400 s, derived on the train days only (ATLASv2 Jul 15-16, OpTC Sep 16-19) from links that survive the OS-root cut; stale after 7 days. The train days give a stale limit of 2 days, but their windows are only 2-4 days long, so they cannot show longer gaps; that value changes some streaming scores on the OpTC test streams (second table), so config uses one week, longer than any evaluation stream. That choice was made after seeing the second table; it does not touch any detection result, which come from the batch scores.

| Dataset | Train links | Children logged after the parent's exit | Longest exit-to-child (s) | Longest touch gap (s) |
|---|---|---|---|---|
| atlasv2 | 11211 | 1 | 0 | 87902 |
| optc | 168864 | 367 | 122271 | 147392 |

## Streaming vs batch, per evaluation stream: stale after 7 days (config)

Every process of every evaluation stream (as the experiments score them), five seeds.

| Dataset | Variant/roots | Processes x seeds | Differ | Max abs diff |
|---|---|---|---|---|
| atlasv2 | path/os | 327440 | 0 | 0 |
| atlasv2 | path/rule | 327440 | 0 | 0 |
| atlasv2 | sources/os | 327440 | 0 | 0 |
| atlasv2 | sources/rule | 327440 | 0 | 0 |
| optc | path/os | 3548265 | 0 | 0 |
| optc | path/rule | 3548265 | 0 | 0 |
| optc | sources/os | 3548265 | 0 | 0 |
| optc | sources/rule | 3548265 | 0 | 0 |

## Streaming vs batch, per evaluation stream: stale after 2 days (train days, not used)

Every process of every evaluation stream (as the experiments score them), five seeds.

| Dataset | Variant/roots | Processes x seeds | Differ | Max abs diff |
|---|---|---|---|---|
| atlasv2 | path/os | 327440 | 0 | 0 |
| atlasv2 | path/rule | 327440 | 0 | 0 |
| atlasv2 | sources/os | 327440 | 0 | 0 |
| atlasv2 | sources/rule | 327440 | 0 | 0 |
| optc | path/os | 3548265 | 144 | 90.6 |
| optc | path/rule | 3548265 | 373 | 93.1 |
| optc | sources/os | 3548265 | 139 | 67.6 |
| optc | sources/rule | 3548265 | 373 | 67.6 |

## Continuous streams: limits vs never forgetting

Each capture's whole stream without daily restarts (as a device runs), seed 1, OS roots.

| Dataset | Variant | Events | Scores that differ | Exit-grace evictions | Stale evictions | Peak states (limits) | Peak states (never forget) |
|---|---|---|---|---|---|---|---|
| atlasv2 | path | 130846 | 0 | 18874 | 0 | 10780 | 28149 |
| atlasv2 | sources | 130846 | 0 | 18874 | 0 | 10780 | 28149 |
| optc | path | 1413216 | 0 | 22173 | 434 | 2404 | 4563 |
| optc | sources | 1413216 | 0 | 22173 | 434 | 2404 | 4563 |
