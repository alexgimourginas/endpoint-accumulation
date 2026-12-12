# Accumulators on OpTC at 1x

Five hosts, test Sep 20-25, 5 seeds. Units (scenario@host, observable labeled processes): sc1@sysclient0201 (216), sc1@sysclient0402 (213), sc2@sysclient0501 (64), sc3@sysclient0051 (54), sc3@sysclient0351 (8). Each cell: detection rate over seeds, [masked share], (mean TTD from the unit's first labeled malicious process). Scenario columns: detected when any of its hosts is. False alerts: state episodes per host-week on the test stream with labeled processes removed. Allowlists have no budget.

## Budget 1/host-week

| Accumulator | sc1@sysclient0201 | sc1@sysclient0402 | sc2@sysclient0501 | sc3@sysclient0051 | sc3@sysclient0351 | sc1 | sc2 | sc3 | FA 0051 | FA 0201 | FA 0351 | FA 0402 | FA 0501 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| none | 1.0 (2 min) | 1.0 (0 min) | 1.0 (101 min) | 0 | 0 | 1.0 (0 min) | 1.0 (101 min) | 0 | 1.2 | 0.7 | 0.0 | 0.0 | 1.0 |
| v1_600s | 1.0 (2 min) | 1.0 (0 min) | 1.0 (74 min) | 0 | 0 | 1.0 (0 min) | 1.0 (74 min) | 0 | 2.2 | 1.0 | 0.0 | 0.0 | 1.2 |
| fixed_600s | 0.6 (111 min) | 0.8 (6 min) | 0 | 0 | 0 | 0.8 (6 min) | 0 | 0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_3600s | 0.6 (111 min) | 0.8 (6 min) | 0 | 0 | 0 | 0.8 (6 min) | 0 | 0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_86400s | 0.4 (111 min) | 0.8 (6 min) | 1.0 (1406 min) | 0 | 0 | 0.8 (6 min) | 1.0 (1406 min) | 0 | 0.0 | 0.0 | 0.0 | 0.5 | 2.4 |
| cusum | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| multiscale | 0.6 (111 min) | 0.8 [0.2m] (4 min) | 0 | 0 | 0 | 0.8 (4 min) | 0 | 0 | 0.0 | 0.0 | 0.0 | 1.2 | 0.5 |
| lineage | 0.4 (94 min) | 0 | 1.0 (19 min) | 0 | 0 | 0.4 (94 min) | 1.0 (19 min) | 0 | 0.0 | 0.0 | 0.2 | 0.0 | 0.0 |
| lineage_tree | 0.8 (111 min) | 0.8 (6 min) | 1.0 (34 min) | 1.0 (27 min) | 0 | 0.8 (6 min) | 1.0 (34 min) | 1.0 (27 min) | 4.6 | 3.9 | 4.6 | 25.0 | 7.3 |

## Budget 2/host-week

| Accumulator | sc1@sysclient0201 | sc1@sysclient0402 | sc2@sysclient0501 | sc3@sysclient0051 | sc3@sysclient0351 | sc1 | sc2 | sc3 | FA 0051 | FA 0201 | FA 0351 | FA 0402 | FA 0501 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| none | 1.0 (1 min) | 1.0 (0 min) | 1.0 (5 min) | 0.4 (39 min) | 0 | 1.0 (0 min) | 1.0 (5 min) | 0.4 (39 min) | 2.9 | 1.7 | 0.2 | 0.5 | 2.2 |
| v1_600s | 1.0 (1 min) | 1.0 (0 min) | 1.0 (11 min) | 0.4 (39 min) | 0 | 1.0 (0 min) | 1.0 (11 min) | 0.4 (39 min) | 2.7 | 1.5 | 0.0 | 0.0 | 1.7 |
| fixed_600s | 0.6 (111 min) | 0.8 (6 min) | 0 | 0 | 0 | 0.8 (6 min) | 0 | 0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_3600s | 0.6 (111 min) | 0.8 (6 min) | 1.0 (183 min) | 0.8 (48 min) | 0 | 0.8 (6 min) | 1.0 (183 min) | 0.8 (48 min) | 0.5 | 0.0 | 0.0 | 0.0 | 1.2 |
| fixed_86400s | 0.6 (111 min) | 1.0 [0.6m] (2 min) | 1.0 (179 min) | 0 | 0 | 1.0 (2 min) | 1.0 (179 min) | 0 | 0.0 | 0.0 | 0.0 | 7.5 | 1.7 |
| cusum | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| multiscale | 0.6 (111 min) | 0.8 [0.2m] (4 min) | 0 | 0 | 0 | 0.8 (4 min) | 0 | 0 | 0.0 | 0.0 | 0.0 | 1.2 | 0.5 |
| lineage | 0.4 (94 min) | 0 | 1.0 (19 min) | 0 | 0 | 0.4 (94 min) | 1.0 (19 min) | 0 | 0.0 | 0.0 | 0.2 | 0.0 | 0.0 |
| lineage_tree | 0.8 (84 min) | 0.8 (6 min) | 1.0 (29 min) | 1.0 (27 min) | 0 | 0.8 (6 min) | 1.0 (29 min) | 1.0 (27 min) | 4.6 | 3.9 | 4.6 | 25.0 | 7.3 |

## Budget 5/host-week

| Accumulator | sc1@sysclient0201 | sc1@sysclient0402 | sc2@sysclient0501 | sc3@sysclient0051 | sc3@sysclient0351 | sc1 | sc2 | sc3 | FA 0051 | FA 0201 | FA 0351 | FA 0402 | FA 0501 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| none | 1.0 (0 min) | 1.0 (0 min) | 1.0 (0 min) | 1.0 (39 min) | 0 | 1.0 (0 min) | 1.0 (0 min) | 1.0 (39 min) | 3.9 | 3.2 | 1.0 | 1.0 | 2.7 |
| v1_600s | 1.0 (0 min) | 1.0 (0 min) | 1.0 (0 min) | 1.0 (39 min) | 0 | 1.0 (0 min) | 1.0 (0 min) | 1.0 (39 min) | 2.9 | 2.9 | 0.0 | 0.0 | 1.9 |
| fixed_600s | 0.6 (111 min) | 0.8 (6 min) | 1.0 (169 min) | 1.0 (39 min) | 0 | 0.8 (6 min) | 1.0 (169 min) | 1.0 (39 min) | 1.2 | 0.7 | 0.0 | 0.5 | 2.4 |
| fixed_3600s | 0.6 (111 min) | 0.8 (6 min) | 1.0 (27 min) | 1.0 (39 min) | 0 | 0.8 (6 min) | 1.0 (27 min) | 1.0 (39 min) | 1.9 | 0.5 | 0.2 | 0.5 | 2.7 |
| fixed_86400s | 1.0 [0.8m] (0 min) | 1.0 [1.0m] (0 min) | 1.0 [0.2m] (13 min) | 1.0 [0.4m] (8 min) | 1.0 [0.6m] (1 min) | 1.0 (0 min) | 1.0 (13 min) | 1.0 (1 min) | 6.5 | 8.7 | 7.0 | 1.7 | 6.3 |
| cusum | 0.6 (38 min) | 0.8 (6 min) | 1.0 (0 min) | 1.0 (17 min) | 0.6 (4 min) | 0.8 (6 min) | 1.0 (0 min) | 1.0 (4 min) | 3.4 | 0.7 | 1.7 | 3.2 | 1.7 |
| multiscale | 0.6 (111 min) | 0.8 [0.2m] (4 min) | 0 | 0.2 (39 min) | 0 | 0.8 (4 min) | 0 | 0.2 (39 min) | 0.0 | 0.5 | 0.0 | 1.5 | 1.7 |
| lineage | 0.4 (48 min) | 0 | 1.0 (19 min) | 0 | 0 | 0.4 (48 min) | 1.0 (19 min) | 0 | 0.0 | 0.0 | 0.2 | 0.0 | 0.2 |
| lineage_tree | 0.8 (84 min) | 0.8 (6 min) | 1.0 (29 min) | 1.0 (27 min) | 0 | 0.8 (6 min) | 1.0 (29 min) | 1.0 (27 min) | 4.8 | 3.9 | 4.6 | 25.0 | 7.3 |

## Allowlists

| Accumulator | sc1@sysclient0201 | sc1@sysclient0402 | sc2@sysclient0501 | sc3@sysclient0051 | sc3@sysclient0351 | sc1 | sc2 | sc3 | FA 0051 | FA 0201 | FA 0351 | FA 0402 | FA 0501 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| allow_name | 1.0 [1.0m] (2 min) | 0 | 1.0 (34 min) | 1.0 (0 min) | 1.0 (0 min) | 1.0 (2 min) | 1.0 (34 min) | 1.0 (0 min) | 14.5 | 10.9 | 9.7 | 1.2 | 15.8 |
| allow_pair | 1.0 [1.0m] (2 min) | 1.0 (0 min) | 1.0 [1.0m] (0 min) | 1.0 (0 min) | 1.0 (0 min) | 1.0 (0 min) | 1.0 (0 min) | 1.0 (0 min) | 75.1 | 65.4 | 63.0 | 81.2 | 73.9 |

