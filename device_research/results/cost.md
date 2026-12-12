# Cost of the accumulators on OpTC

Streaming versions (score.device.online) on the 15 hosts' full streams (Sep 16-25, 1413216 process creations and terminations). Lineage path and sources use the OS roots; `lineage path, rule roots` is the variant selected on OpTC (path/rule). Only the accumulator update is measured; evidence is precomputed. Pure Python 3.11, single thread, one laptop/desktop; compare accumulators, not absolute numbers. Lineage handles terminations and stores only non-zero, non-root lineage states, bounded by the config limits (lineage.online): an exited process's state is kept 122400 s after its exit and a state untouched for 7 days is dropped (device_research/results/lineage_eviction.md); the others ignore terminations. State KB: the largest size of the accumulator's own state (container, keys and values; sys.getsizeof; for lineage also the touch order, exit times and live pid table), sampled every 2000 events. Peak KB: tracemalloc's peak during the run, which also counts lazy imports and temporaries and varies between runs; treat it as an upper bound. Figure: figures/cost_state_over_time.png.

| Accumulator | Updates | p50 us | p99 us | p99.9 us | max us | Peak state items (host) | State KB (host) | Peak KB (host) |
|---|---|---|---|---|---|---|---|---|
| event-only | 709653 | 0.40 | 0.80 | 0.90 | 68 | 0 | 0 | 3 |
| v1 chain | 709653 | 1.00 | 3.60 | 9.40 | 84 | 23 | 3 | 6 |
| fixed 1 h | 709653 | 0.50 | 1.00 | 1.60 | 78 | 261 | 29 | 6 |
| CUSUM | 709653 | 0.50 | 1.10 | 1.30 | 76 | 1 | 0 | 3 |
| lineage path | 1413216 | 2.80 | 7.40 | 11.10 | 4285 | 2398 | 1232 | 8474 |
| lineage sources | 1413216 | 3.10 | 8.60 | 14.60 | 5023 | 2398 | 1326 | 7799 |
| lineage path, rule roots | 1413216 | 2.80 | 8.10 | 13.10 | 4272 | 1160 | 701 | 7885 |

## Per host

Evictions (lineage only): states dropped after the exit grace / as stale.

| Host | Accumulator | p50 us | p99 us | Peak items | Items at end | State KB | Evictions exit/stale |
|---|---|---|---|---|---|---|---|
| sysclient0051 | event-only | 0.40 | 0.60 | 0 | 0 | 0 | - |
| sysclient0051 | v1 chain | 1.00 | 4.10 | 4 | 1 | 1 | - |
| sysclient0051 | fixed 1 h | 0.50 | 0.60 | 32 | 63 | 5 | - |
| sysclient0051 | CUSUM | 0.50 | 0.70 | 1 | 1 | 0 | - |
| sysclient0051 | lineage path | 2.80 | 5.80 | 704 | 587 | 412 | 1440/8 |
| sysclient0051 | lineage sources | 3.00 | 6.50 | 704 | 587 | 438 | 1440/8 |
| sysclient0051 | lineage path, rule roots | 2.90 | 10.40 | 490 | 492 | 338 | 1143/12 |
| sysclient0069 | event-only | 0.40 | 0.60 | 0 | 0 | 0 | - |
| sysclient0069 | v1 chain | 1.00 | 3.70 | 7 | 0 | 1 | - |
| sysclient0069 | fixed 1 h | 0.50 | 0.90 | 22 | 10 | 3 | - |
| sysclient0069 | CUSUM | 0.50 | 1.10 | 1 | 1 | 0 | - |
| sysclient0069 | lineage path | 2.80 | 7.90 | 309 | 242 | 207 | 795/15 |
| sysclient0069 | lineage sources | 3.10 | 8.50 | 309 | 242 | 219 | 795/15 |
| sysclient0069 | lineage path, rule roots | 2.80 | 7.80 | 326 | 260 | 211 | 716/20 |
| sysclient0104 | event-only | 0.40 | 0.80 | 0 | 0 | 0 | - |
| sysclient0104 | v1 chain | 1.10 | 3.10 | 4 | 0 | 1 | - |
| sysclient0104 | fixed 1 h | 0.50 | 1.00 | 9 | 33 | 2 | - |
| sysclient0104 | CUSUM | 0.50 | 0.60 | 1 | 1 | 0 | - |
| sysclient0104 | lineage path | 2.80 | 6.80 | 266 | 164 | 198 | 601/14 |
| sysclient0104 | lineage sources | 3.00 | 6.80 | 266 | 164 | 207 | 601/14 |
| sysclient0104 | lineage path, rule roots | 2.80 | 7.50 | 239 | 158 | 165 | 554/21 |
| sysclient0170 | event-only | 0.40 | 0.70 | 0 | 0 | 0 | - |
| sysclient0170 | v1 chain | 1.00 | 3.80 | 17 | 0 | 3 | - |
| sysclient0170 | fixed 1 h | 0.50 | 1.10 | 37 | 19 | 5 | - |
| sysclient0170 | CUSUM | 0.50 | 1.00 | 1 | 1 | 0 | - |
| sysclient0170 | lineage path | 2.80 | 7.60 | 362 | 265 | 237 | 1217/15 |
| sysclient0170 | lineage sources | 3.00 | 8.10 | 362 | 265 | 251 | 1217/15 |
| sysclient0170 | lineage path, rule roots | 2.80 | 6.60 | 406 | 291 | 286 | 1196/25 |
| sysclient0201 | event-only | 0.40 | 0.70 | 0 | 0 | 0 | - |
| sysclient0201 | v1 chain | 1.10 | 4.00 | 11 | 0 | 2 | - |
| sysclient0201 | fixed 1 h | 0.50 | 1.00 | 15 | 9 | 3 | - |
| sysclient0201 | CUSUM | 0.50 | 1.10 | 1 | 1 | 0 | - |
| sysclient0201 | lineage path | 2.80 | 6.80 | 1149 | 657 | 573 | 2085/27 |
| sysclient0201 | lineage sources | 3.10 | 10.50 | 1149 | 657 | 618 | 2085/27 |
| sysclient0201 | lineage path, rule roots | 2.80 | 7.90 | 722 | 416 | 423 | 1576/29 |
| sysclient0203 | event-only | 0.40 | 0.80 | 0 | 0 | 0 | - |
| sysclient0203 | v1 chain | 1.10 | 3.50 | 4 | 0 | 1 | - |
| sysclient0203 | fixed 1 h | 0.50 | 1.00 | 19 | 12 | 3 | - |
| sysclient0203 | CUSUM | 0.50 | 1.10 | 1 | 1 | 0 | - |
| sysclient0203 | lineage path | 2.80 | 7.50 | 730 | 295 | 421 | 1623/44 |
| sysclient0203 | lineage sources | 3.10 | 8.70 | 730 | 295 | 450 | 1623/44 |
| sysclient0203 | lineage path, rule roots | 2.80 | 8.00 | 469 | 307 | 348 | 1313/37 |
| sysclient0205 | event-only | 0.40 | 0.40 | 0 | 0 | 0 | - |
| sysclient0205 | v1 chain | 1.00 | 3.80 | 23 | 0 | 3 | - |
| sysclient0205 | fixed 1 h | 0.50 | 1.00 | 28 | 18 | 4 | - |
| sysclient0205 | CUSUM | 0.50 | 1.00 | 1 | 1 | 0 | - |
| sysclient0205 | lineage path | 2.80 | 8.00 | 411 | 298 | 306 | 1180/43 |
| sysclient0205 | lineage sources | 3.10 | 8.40 | 411 | 298 | 322 | 1180/43 |
| sysclient0205 | lineage path, rule roots | 2.90 | 7.80 | 465 | 322 | 344 | 1218/51 |
| sysclient0255 | event-only | 0.40 | 0.80 | 0 | 0 | 0 | - |
| sysclient0255 | v1 chain | 1.10 | 3.50 | 21 | 0 | 3 | - |
| sysclient0255 | fixed 1 h | 0.50 | 0.90 | 26 | 15 | 3 | - |
| sysclient0255 | CUSUM | 0.50 | 1.00 | 1 | 1 | 0 | - |
| sysclient0255 | lineage path | 2.80 | 7.70 | 420 | 282 | 291 | 1248/28 |
| sysclient0255 | lineage sources | 3.10 | 8.50 | 420 | 282 | 305 | 1248/28 |
| sysclient0255 | lineage path, rule roots | 2.90 | 8.00 | 411 | 301 | 306 | 1230/32 |
| sysclient0321 | event-only | 0.40 | 0.80 | 0 | 0 | 0 | - |
| sysclient0321 | v1 chain | 1.10 | 3.40 | 7 | 0 | 2 | - |
| sysclient0321 | fixed 1 h | 0.50 | 1.00 | 8 | 19 | 2 | - |
| sysclient0321 | CUSUM | 0.50 | 0.60 | 1 | 1 | 0 | - |
| sysclient0321 | lineage path | 2.80 | 6.50 | 527 | 327 | 293 | 1274/29 |
| sysclient0321 | lineage sources | 3.10 | 8.20 | 527 | 327 | 313 | 1274/29 |
| sysclient0321 | lineage path, rule roots | 2.80 | 7.90 | 419 | 339 | 285 | 980/29 |
| sysclient0351 | event-only | 0.40 | 0.90 | 0 | 0 | 0 | - |
| sysclient0351 | v1 chain | 1.00 | 3.20 | 9 | 1 | 2 | - |
| sysclient0351 | fixed 1 h | 0.50 | 1.00 | 13 | 35 | 2 | - |
| sysclient0351 | CUSUM | 0.50 | 1.10 | 1 | 1 | 0 | - |
| sysclient0351 | lineage path | 2.80 | 7.70 | 2398 | 1080 | 1232 | 3465/18 |
| sysclient0351 | lineage sources | 3.10 | 7.70 | 2398 | 1080 | 1326 | 3465/18 |
| sysclient0351 | lineage path, rule roots | 2.80 | 7.10 | 438 | 377 | 321 | 1390/25 |
| sysclient0355 | event-only | 0.40 | 0.80 | 0 | 0 | 0 | - |
| sysclient0355 | v1 chain | 1.00 | 3.60 | 4 | 1 | 1 | - |
| sysclient0355 | fixed 1 h | 0.50 | 0.80 | 15 | 19 | 2 | - |
| sysclient0355 | CUSUM | 0.50 | 0.80 | 1 | 1 | 0 | - |
| sysclient0355 | lineage path | 2.80 | 7.40 | 306 | 286 | 198 | 699/20 |
| sysclient0355 | lineage sources | 3.10 | 8.10 | 306 | 286 | 210 | 699/20 |
| sysclient0355 | lineage path, rule roots | 2.80 | 7.70 | 340 | 276 | 220 | 699/23 |
| sysclient0358 | event-only | 0.40 | 0.70 | 0 | 0 | 0 | - |
| sysclient0358 | v1 chain | 1.00 | 3.20 | 8 | 0 | 2 | - |
| sysclient0358 | fixed 1 h | 0.50 | 0.90 | 16 | 22 | 2 | - |
| sysclient0358 | CUSUM | 0.50 | 0.90 | 1 | 1 | 0 | - |
| sysclient0358 | lineage path | 2.80 | 7.50 | 998 | 305 | 525 | 1811/35 |
| sysclient0358 | lineage sources | 3.10 | 8.30 | 998 | 305 | 564 | 1811/35 |
| sysclient0358 | lineage path, rule roots | 2.80 | 9.20 | 432 | 335 | 305 | 1197/35 |
| sysclient0402 | event-only | 0.70 | 0.90 | 0 | 0 | 0 | - |
| sysclient0402 | v1 chain | 1.40 | 7.60 | 5 | 0 | 2 | - |
| sysclient0402 | fixed 1 h | 0.50 | 0.90 | 261 | 20 | 29 | - |
| sysclient0402 | CUSUM | 0.50 | 0.90 | 1 | 1 | 0 | - |
| sysclient0402 | lineage path | 2.80 | 7.50 | 1048 | 527 | 615 | 2716/98 |
| sysclient0402 | lineage sources | 3.00 | 8.90 | 1048 | 527 | 656 | 2716/98 |
| sysclient0402 | lineage path, rule roots | 2.80 | 8.20 | 1160 | 501 | 701 | 2634/83 |
| sysclient0419 | event-only | 0.40 | 0.80 | 0 | 0 | 0 | - |
| sysclient0419 | v1 chain | 1.00 | 3.70 | 4 | 1 | 1 | - |
| sysclient0419 | fixed 1 h | 0.50 | 1.10 | 7 | 23 | 1 | - |
| sysclient0419 | CUSUM | 0.50 | 0.80 | 1 | 1 | 0 | - |
| sysclient0419 | lineage path | 2.70 | 6.80 | 771 | 322 | 436 | 1345/21 |
| sysclient0419 | lineage sources | 3.00 | 7.40 | 771 | 322 | 467 | 1345/21 |
| sysclient0419 | lineage path, rule roots | 2.80 | 5.70 | 360 | 300 | 227 | 783/23 |
| sysclient0462 | event-only | 0.40 | 0.60 | 0 | 0 | 0 | - |
| sysclient0462 | v1 chain | 1.00 | 3.60 | 4 | 1 | 1 | - |
| sysclient0462 | fixed 1 h | 0.50 | 0.90 | 6 | 20 | 1 | - |
| sysclient0462 | CUSUM | 0.50 | 1.20 | 1 | 1 | 0 | - |
| sysclient0462 | lineage path | 2.80 | 7.50 | 323 | 274 | 215 | 674/19 |
| sysclient0462 | lineage sources | 3.10 | 9.20 | 323 | 274 | 224 | 674/19 |
| sysclient0462 | lineage path, rule roots | 2.80 | 7.80 | 347 | 276 | 222 | 750/24 |
