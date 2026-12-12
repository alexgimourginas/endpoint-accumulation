# Score-level sensitivity on OpTC

5 seeds. Attack steps (labeled processes less than 300 s apart) placed into the host's own test stream without them, from 2019-09-20 at the original time of day. No repetition of the benign stream: steps past its end are dropped. Each cell: units detected of 5 (sum of per-unit rates) [masked] and the median over units of the mean TTD in minutes.

Steps dropped for running past the end of the test data: sc2@sysclient0501/86400: 4.

## Budget 1/host-week, all sources

| Accumulator | original | 1 min | 10 min | 1 h | 6 h | 24 h |
|---|---|---|---|---|---|---|
| none | 3.0 (2 min) | 3.0 (2 min) | 3.0 (2 min) | 3.0 (2 min) | 3.0 (2 min) | 2.4 (2 min) |
| v1_600s | 2.4 (2 min) | 2.8 (2 min) | 2.4 (2 min) | 2.8 (2 min) | 2.2 (2 min) | 2.0 (2 min) |
| fixed_600s | 1.4 (59 min) | 1.4 (3 min) | 1.4 (16 min) | 1.4 (91 min) | 1.4 (541 min) | 1.4 (2161 min) |
| fixed_3600s | 1.4 (59 min) | 1.4 (3 min) | 1.4 (16 min) | 1.4 (91 min) | 1.4 (541 min) | 1.4 (2161 min) |
| fixed_86400s | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 1.6 (4322 min) |
| cusum | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| multiscale | 1.4 (59 min) | 1.4 (3 min) | 1.4 (16 min) | 1.4 (91 min) | 1.4 (541 min) | 1.4 (2161 min) |
| lineage | 1.4 (56 min) | 1.4 (2 min) | 1.4 (13 min) | 1.4 (73 min) | 1.4 (433 min) | 1.4 (1729 min) |
| lineage_tree | 3.6 (31 min) | 3.6 (3 min) | 3.6 (21 min) | 3.6 (97 min) | 3.6 (547 min) | 3.6 (2167 min) |

## Budget 1/host-week, without sigma

| Accumulator | original | 1 min | 10 min | 1 h | 6 h | 24 h |
|---|---|---|---|---|---|---|
| none | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| v1_600s | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_600s | 1.4 (59 min) | 1.4 (3 min) | 1.4 (16 min) | 1.4 (91 min) | 1.4 (541 min) | 1.4 (2161 min) |
| fixed_3600s | 1.4 (59 min) | 1.4 (3 min) | 1.4 (16 min) | 1.4 (91 min) | 1.4 (541 min) | 1.4 (2161 min) |
| fixed_86400s | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 1.6 (4322 min) |
| cusum | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| multiscale | 1.4 (59 min) | 1.4 (3 min) | 1.4 (16 min) | 1.4 (91 min) | 1.4 (541 min) | 1.4 (2161 min) |
| lineage | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| lineage_tree | 3.2 (38 min) | 3.2 (4 min) | 3.2 (23 min) | 3.2 (98 min) | 3.2 (548 min) | 3.2 (2168 min) |

## Budget 1/host-week, without novelty

| Accumulator | original | 1 min | 10 min | 1 h | 6 h | 24 h |
|---|---|---|---|---|---|---|
| none | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| v1_600s | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_600s | 1.4 (59 min) | 1.4 (3 min) | 1.4 (16 min) | 1.4 (91 min) | 1.4 (541 min) | 1.4 (2161 min) |
| fixed_3600s | 1.4 (59 min) | 1.4 (3 min) | 1.4 (16 min) | 1.4 (91 min) | 1.4 (541 min) | 1.4 (2161 min) |
| fixed_86400s | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 1.6 (4322 min) |
| cusum | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| multiscale | 1.4 (59 min) | 1.4 (3 min) | 1.4 (16 min) | 1.4 (91 min) | 1.4 (541 min) | 1.4 (2161 min) |
| lineage | 1.0 (29 min) | 1.0 (2 min) | 1.0 (18 min) | 1.0 (108 min) | 1.0 (648 min) | 1.0 (2592 min) |
| lineage_tree | 3.4 (32 min) | 3.4 (3 min) | 3.4 (21 min) | 3.4 (98 min) | 3.4 (548 min) | 3.4 (2168 min) |

## Budget 1/host-week, without autoencoder

| Accumulator | original | 1 min | 10 min | 1 h | 6 h | 24 h |
|---|---|---|---|---|---|---|
| none | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| v1_600s | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_600s | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_3600s | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_86400s | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.8 (7204 min) |
| cusum | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| multiscale | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| lineage | 0.6 (34 min) | 0.6 (2 min) | 0.6 (20 min) | 0.6 (120 min) | 0.6 (720 min) | 0.6 (2880 min) |
| lineage_tree | 1.0 (36 min) | 1.0 (2 min) | 1.0 (22 min) | 1.0 (132 min) | 1.0 (792 min) | 1.0 (3168 min) |

## Budget 2/host-week, all sources

| Accumulator | original | 1 min | 10 min | 1 h | 6 h | 24 h |
|---|---|---|---|---|---|---|
| none | 3.4 (3 min) | 3.4 (1 min) | 3.4 (4 min) | 3.4 (19 min) | 3.4 (109 min) | 3.4 (433 min) |
| v1_600s | 3.4 (6 min) | 3.4 (1 min) | 3.4 (15 min) | 3.4 (43 min) | 3.4 (145 min) | 3.2 (541 min) |
| fixed_600s | 1.4 (59 min) | 1.4 (3 min) | 1.4 (16 min) | 1.4 (91 min) | 1.4 (541 min) | 1.4 (2161 min) |
| fixed_3600s | 1.4 (59 min) | 1.8 (4 min) | 1.4 (16 min) | 1.4 (91 min) | 2.4 (384 min) | 1.4 (2161 min) |
| fixed_86400s | 0.4 (759 min) | 0.2 (4 min) | 0.2 (22 min) | 0.2 (122 min) | 1.4 (541 min) | 2.8 (2179 min) |
| cusum | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| multiscale | 1.4 (59 min) | 1.4 (3 min) | 1.4 (16 min) | 1.4 (91 min) | 1.4 (541 min) | 1.4 (2161 min) |
| lineage | 1.4 (56 min) | 1.4 (2 min) | 1.4 (13 min) | 1.4 (73 min) | 1.4 (433 min) | 1.4 (1729 min) |
| lineage_tree | 3.6 (29 min) | 3.6 (3 min) | 3.6 (18 min) | 3.6 (83 min) | 3.6 (458 min) | 3.6 (1808 min) |

## Budget 2/host-week, without sigma

| Accumulator | original | 1 min | 10 min | 1 h | 6 h | 24 h |
|---|---|---|---|---|---|---|
| none | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| v1_600s | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_600s | 1.4 (59 min) | 1.4 (3 min) | 1.4 (16 min) | 1.4 (91 min) | 1.4 (541 min) | 1.4 (2161 min) |
| fixed_3600s | 1.4 (59 min) | 1.4 (3 min) | 1.4 (16 min) | 1.4 (91 min) | 2.4 (389 min) | 1.4 (2161 min) |
| fixed_86400s | 0.0 | 0.0 | 0.0 | 0.0 | 1.4 (541 min) | 2.6 (2882 min) |
| cusum | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| multiscale | 1.4 (59 min) | 1.4 (3 min) | 1.4 (16 min) | 1.4 (91 min) | 1.4 (541 min) | 1.4 (2161 min) |
| lineage | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| lineage_tree | 3.2 (36 min) | 3.2 (4 min) | 3.2 (23 min) | 3.2 (98 min) | 3.2 (548 min) | 3.2 (2168 min) |

## Budget 2/host-week, without novelty

| Accumulator | original | 1 min | 10 min | 1 h | 6 h | 24 h |
|---|---|---|---|---|---|---|
| none | 1.6 (0 min) | 1.6 (0 min) | 1.6 (0 min) | 1.6 (0 min) | 1.6 (0 min) | 1.6 (0 min) |
| v1_600s | 1.6 (2 min) | 1.6 (2 min) | 1.6 (2 min) | 1.6 (2 min) | 1.6 (2 min) | 1.6 (2 min) |
| fixed_600s | 1.4 (59 min) | 1.4 (3 min) | 1.4 (16 min) | 1.4 (91 min) | 1.4 (541 min) | 1.4 (2161 min) |
| fixed_3600s | 1.4 (59 min) | 1.4 (3 min) | 1.4 (16 min) | 1.4 (91 min) | 2.4 (385 min) | 1.4 (2161 min) |
| fixed_86400s | 0.0 | 0.0 | 0.0 | 0.0 | 1.4 (541 min) | 2.6 (2882 min) |
| cusum | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| multiscale | 1.4 (59 min) | 1.4 (3 min) | 1.4 (16 min) | 1.4 (91 min) | 1.4 (541 min) | 1.4 (2161 min) |
| lineage | 1.0 (29 min) | 1.0 (2 min) | 1.0 (18 min) | 1.0 (108 min) | 1.0 (648 min) | 1.0 (2592 min) |
| lineage_tree | 3.6 (32 min) | 3.6 (3 min) | 3.6 (21 min) | 3.6 (97 min) | 3.6 (547 min) | 3.6 (2167 min) |

## Budget 2/host-week, without autoencoder

| Accumulator | original | 1 min | 10 min | 1 h | 6 h | 24 h |
|---|---|---|---|---|---|---|
| none | 1.2 (0 min) | 1.2 (0 min) | 1.2 (0 min) | 1.2 (0 min) | 1.2 (0 min) | 1.2 (0 min) |
| v1_600s | 0.8 (24 min) | 0.8 (2 min) | 0.8 (16 min) | 0.8 (91 min) | 0.8 (541 min) | 0.8 (2161 min) |
| fixed_600s | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_3600s | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_86400s | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 1.6 (4322 min) |
| cusum | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| multiscale | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| lineage | 0.6 (34 min) | 0.6 (2 min) | 0.6 (20 min) | 0.6 (120 min) | 0.6 (720 min) | 0.6 (2880 min) |
| lineage_tree | 1.0 (36 min) | 1.0 (2 min) | 1.0 (22 min) | 1.0 (132 min) | 1.0 (792 min) | 1.0 (3168 min) |

## Budget 5/host-week, all sources

| Accumulator | original | 1 min | 10 min | 1 h | 6 h | 24 h |
|---|---|---|---|---|---|---|
| none | 4.0 (0 min) | 4.0 (0 min) | 4.0 (0 min) | 4.0 (0 min) | 4.0 (0 min) | 4.0 (0 min) |
| v1_600s | 4.0 (0 min) | 4.0 (0 min) | 4.0 (0 min) | 4.0 (0 min) | 4.0 (0 min) | 4.0 (0 min) |
| fixed_600s | 1.4 (59 min) | 2.4 (4 min) | 1.4 (16 min) | 1.6 (89 min) | 2.4 (373 min) | 1.4 (2161 min) |
| fixed_3600s | 3.2 (44 min) | 3.4 (6 min) | 3.4 (28 min) | 2.4 (85 min) | 2.4 (375 min) | 2.4 (1464 min) |
| fixed_86400s | 3.4 (73 min) | 3.4 (7 min) | 3.4 (29 min) | 3.4 (104 min) | 4.0 (441 min) | 4.0 (1441 min) |
| cusum | 3.4 (41 min) | 3.4 (3 min) | 3.4 (25 min) | 3.4 (103 min) | 2.6 (373 min) | 3.4 (2173 min) |
| multiscale | 1.4 (59 min) | 1.4 (3 min) | 1.4 (16 min) | 1.4 (91 min) | 1.4 (541 min) | 1.4 (2161 min) |
| lineage | 1.4 (33 min) | 1.4 (2 min) | 1.4 (11 min) | 1.4 (58 min) | 1.4 (343 min) | 1.4 (1369 min) |
| lineage_tree | 3.6 (29 min) | 3.6 (3 min) | 3.6 (18 min) | 3.6 (83 min) | 3.6 (458 min) | 3.6 (1808 min) |

## Budget 5/host-week, without sigma

| Accumulator | original | 1 min | 10 min | 1 h | 6 h | 24 h |
|---|---|---|---|---|---|---|
| none | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| v1_600s | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_600s | 1.4 (59 min) | 1.4 (3 min) | 1.4 (16 min) | 1.4 (91 min) | 2.4 (373 min) | 1.4 (2161 min) |
| fixed_3600s | 2.4 (42 min) | 3.2 (16 min) | 2.4 (22 min) | 2.4 (91 min) | 2.4 (376 min) | 2.4 (1471 min) |
| fixed_86400s | 3.0 (79 min) | 2.2 (17 min) | 2.2 (32 min) | 3.0 (106 min) | 3.8 (548 min) | 4.0 (1441 min) |
| cusum | 3.0 (74 min) | 3.4 (9 min) | 3.4 (27 min) | 3.2 (103 min) | 2.6 (373 min) | 3.4 (2173 min) |
| multiscale | 1.4 (59 min) | 1.4 (3 min) | 1.4 (16 min) | 1.4 (91 min) | 1.4 (541 min) | 1.4 (2161 min) |
| lineage | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| lineage_tree | 3.2 (36 min) | 3.2 (4 min) | 3.2 (23 min) | 3.2 (98 min) | 3.2 (548 min) | 3.2 (2168 min) |

## Budget 5/host-week, without novelty

| Accumulator | original | 1 min | 10 min | 1 h | 6 h | 24 h |
|---|---|---|---|---|---|---|
| none | 4.0 (0 min) | 4.0 (0 min) | 4.0 (0 min) | 4.0 (0 min) | 4.0 (0 min) | 4.0 (0 min) |
| v1_600s | 3.2 (1 min) | 3.2 (1 min) | 3.2 (1 min) | 3.2 (1 min) | 3.2 (1 min) | 3.2 (1 min) |
| fixed_600s | 1.4 (59 min) | 2.4 (4 min) | 1.4 (16 min) | 1.4 (91 min) | 2.4 (373 min) | 1.4 (2161 min) |
| fixed_3600s | 2.4 (39 min) | 3.4 (9 min) | 2.6 (28 min) | 2.4 (86 min) | 2.4 (375 min) | 2.4 (1465 min) |
| fixed_86400s | 3.4 (78 min) | 3.4 (13 min) | 3.4 (31 min) | 3.4 (105 min) | 4.0 (513 min) | 4.0 (1441 min) |
| cusum | 3.4 (43 min) | 3.4 (4 min) | 3.4 (27 min) | 3.4 (103 min) | 2.6 (373 min) | 3.4 (2173 min) |
| multiscale | 1.4 (59 min) | 1.4 (3 min) | 1.4 (16 min) | 1.4 (91 min) | 1.4 (541 min) | 1.4 (2161 min) |
| lineage | 1.2 (61 min) | 1.2 (2 min) | 1.2 (15 min) | 1.2 (85 min) | 1.2 (505 min) | 1.2 (2017 min) |
| lineage_tree | 3.6 (32 min) | 3.6 (3 min) | 3.6 (21 min) | 3.6 (97 min) | 3.6 (547 min) | 3.6 (2167 min) |

## Budget 5/host-week, without autoencoder

| Accumulator | original | 1 min | 10 min | 1 h | 6 h | 24 h |
|---|---|---|---|---|---|---|
| none | 3.0 (0 min) | 3.0 (0 min) | 3.0 (0 min) | 3.0 (0 min) | 3.0 (0 min) | 3.0 (0 min) |
| v1_600s | 2.0 (24 min) | 2.0 (2 min) | 2.0 (16 min) | 2.0 (91 min) | 2.0 (541 min) | 2.0 (2161 min) |
| fixed_600s | 0.0 | 0.4 (9 min) | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_3600s | 0.0 | 1.0 (21 min) | 0.0 | 0.0 | 1.0 (384 min) | 0.0 |
| fixed_86400s | 1.0 (671 min) | 0.6 (27 min) | 0.8 (102 min) | 1.0 (364 min) | 3.6 (517 min) | 4.0 (1441 min) |
| cusum | 1.0 (56 min) | 1.0 (4 min) | 1.0 (32 min) | 1.0 (378 min) | 1.8 (369 min) | 1.0 (7204 min) |
| multiscale | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| lineage | 0.8 (64 min) | 0.8 (3 min) | 0.8 (16 min) | 0.8 (91 min) | 0.8 (541 min) | 0.8 (2161 min) |
| lineage_tree | 1.0 (36 min) | 1.0 (2 min) | 1.0 (22 min) | 1.0 (132 min) | 1.0 (792 min) | 1.0 (3168 min) |

