# OpTC: the 15 hosts in the cache

Corrected release (doi:10.57745/UXCWOC), eCAR events, Sep 16-25 2019. Train: UTC Sep 16-19 (leave-one-day-out); test: Sep 20-25 (attacks Sep 23-25).

## Events per type (all days, millions)

| Object:action | sysclient0051 | sysclient0069 | sysclient0104 | sysclient0170 | sysclient0201 | sysclient0203 | sysclient0205 | sysclient0255 | sysclient0321 | sysclient0351 | sysclient0355 | sysclient0358 | sysclient0402 | sysclient0419 | sysclient0462 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| FLOW:START | 17.407 | 17.954 | 17.512 | 19.465 | 18.880 | 18.678 | 18.779 | 18.828 | 16.057 | 18.966 | 18.593 | 18.818 | 17.636 | 19.532 | 18.730 |
| FLOW:MESSAGE | 7.092 | 7.843 | 7.131 | 9.235 | 7.821 | 7.847 | 7.699 | 7.756 | 7.293 | 7.837 | 7.601 | 7.730 | 7.153 | 9.240 | 7.773 |
| PROCESS:OPEN | 2.611 | 3.115 | 2.311 | 3.932 | 6.110 | 2.920 | 2.636 | 2.530 | 2.342 | 6.034 | 2.830 | 2.783 | 4.025 | 4.038 | 2.882 |
| FILE:MODIFY | 1.623 | 1.465 | 1.423 | 1.843 | 1.714 | 1.587 | 1.556 | 1.530 | 1.484 | 1.744 | 1.576 | 1.528 | 1.980 | 1.886 | 1.600 |
| MODULE:LOAD | 1.494 | 1.285 | 1.165 | 1.638 | 2.562 | 1.295 | 1.249 | 1.229 | 1.344 | 2.640 | 1.281 | 1.284 | 1.963 | 1.683 | 1.296 |
| FILE:READ | 1.134 | 1.046 | 0.839 | 1.550 | 1.581 | 1.012 | 0.950 | 0.904 | 1.042 | 1.606 | 1.004 | 0.981 | 1.784 | 1.574 | 1.025 |
| FILE:WRITE | 1.002 | 1.020 | 0.950 | 1.232 | 1.126 | 1.044 | 1.021 | 1.021 | 0.981 | 1.142 | 1.028 | 1.030 | 1.170 | 1.248 | 1.044 |
| THREAD:TERMINATE | 0.522 | 0.501 | 0.444 | 0.618 | 0.672 | 0.495 | 0.485 | 0.481 | 0.490 | 0.682 | 0.490 | 0.491 | 0.705 | 0.630 | 0.497 |
| THREAD:CREATE | 0.426 | 0.415 | 0.364 | 0.511 | 0.524 | 0.406 | 0.398 | 0.395 | 0.404 | 0.530 | 0.401 | 0.401 | 0.561 | 0.521 | 0.408 |
| FILE:CREATE | 0.361 | 0.401 | 0.334 | 0.506 | 0.413 | 0.373 | 0.366 | 0.366 | 0.396 | 0.420 | 0.373 | 0.369 | 0.449 | 0.512 | 0.373 |
| FILE:RENAME | 0.150 | 0.159 | 0.145 | 0.189 | 0.167 | 0.159 | 0.157 | 0.157 | 0.151 | 0.173 | 0.159 | 0.158 | 0.172 | 0.191 | 0.159 |
| FILE:DELETE | 0.087 | 0.134 | 0.064 | 0.215 | 0.113 | 0.082 | 0.071 | 0.072 | 0.155 | 0.118 | 0.083 | 0.076 | 0.155 | 0.222 | 0.079 |
| THREAD:REMOTE_CREATE | 0.095 | 0.084 | 0.079 | 0.107 | 0.147 | 0.088 | 0.086 | 0.085 | 0.085 | 0.151 | 0.088 | 0.088 | 0.143 | 0.109 | 0.089 |
| REGISTRY:EDIT | 0.070 | 0.054 | 0.054 | 0.075 | 0.082 | 0.064 | 0.058 | 0.057 | 0.060 | 0.085 | 0.065 | 0.062 | 0.139 | 0.077 | 0.065 |
| all | 34.3 | 35.7 | 33.0 | 41.4 | 42.2 | 36.2 | 35.7 | 35.6 | 32.5 | 42.4 | 35.8 | 36.0 | 38.3 | 41.7 | 36.2 |

## Process creations

| Host | Train | Test | First | Last |
|---|---|---|---|---|
| sysclient0051 | 10314 | 34934 | 2019-09-16 23:31 | 2019-09-25 18:38 |
| sysclient0069 | 12309 | 26212 | 2019-09-16 23:32 | 2019-09-25 18:38 |
| sysclient0104 | 9146 | 26537 | 2019-09-16 23:34 | 2019-09-25 18:38 |
| sysclient0170 | 15337 | 32006 | 2019-09-16 23:39 | 2019-09-25 18:38 |
| sysclient0201 | 40219 | 43335 | 2019-09-16 23:41 | 2019-09-25 18:38 |
| sysclient0203 | 12073 | 26869 | 2019-09-16 23:41 | 2019-09-25 18:38 |
| sysclient0205 | 10234 | 27627 | 2019-09-16 23:41 | 2019-09-25 18:38 |
| sysclient0255 | 9543 | 27781 | 2019-09-16 23:44 | 2019-09-25 18:38 |
| sysclient0321 | 7700 | 31813 | 2019-09-16 23:48 | 2019-09-25 18:38 |
| sysclient0351 | 38848 | 47206 | 2019-09-16 23:50 | 2019-09-25 18:38 |
| sysclient0355 | 11536 | 27027 | 2019-09-16 23:50 | 2019-09-25 18:38 |
| sysclient0358 | 11368 | 27388 | 2019-09-16 23:51 | 2019-09-25 18:38 |
| sysclient0402 | 14334 | 40574 | 2019-09-16 23:54 | 2019-09-25 18:38 |
| sysclient0419 | 15972 | 32449 | 2019-09-16 23:55 | 2019-09-25 18:38 |
| sysclient0462 | 12155 | 26807 | 2019-09-16 23:58 | 2019-09-25 18:38 |

## Labeled malicious processes (corrected ground truth)

observable: a PROCESS CREATE with that pid within the label tolerance of the labeled start. unobservable: the process was created before the host's data or its create event is missing.

| Host / scenario | Observable | Unobservable |
|---|---|---|
| sysclient0051/sc3 | 54 | 2 |
| sysclient0069/sc2 | 1 | 1 |
| sysclient0104/sc1 | 2 | 0 |
| sysclient0170/sc1 | 2 | 0 |
| sysclient0201/sc1 | 216 | 0 |
| sysclient0203/sc2 | 2 | 0 |
| sysclient0205/sc1 | 2 | 0 |
| sysclient0255/sc1 | 2 | 0 |
| sysclient0321/sc1 | 1 | 0 |
| sysclient0351/sc3 | 8 | 4 |
| sysclient0355/sc1 | 1 | 1 |
| sysclient0358/sc2 | 1 | 1 |
| sysclient0402/sc1 | 213 | 0 |
| sysclient0419/sc1 | 1 | 1 |
| sysclient0462/sc1 | 1 | 1 |

Labeled processes on hosts not downloaded: sc1: 17, sc2: 105.

## Lineage roots on OpTC train days

Parent links (all process creations): guid 697965, none 11688.

| Image | Processes | Children | Distinct child images | Descendant share |
|---|---|---|---|---|
| services.exe | 65 | 12624 | 17 | 0.8633 |
| svchost.exe | 5839 | 41839 | 81 | 0.8385 |
| wininit.exe | 65 | 178 | 5 | 0.7486 |
| cmd.exe | 60354 | 75153 | 35 | 0.6633 |
| python.exe | 2417 | 75918 | 8 | 0.5420 |
| mantra.exe | 345 | 344 | 2 | 0.4565 |
| csrss.exe | 398 | 34 | 16 | 0.1351 |
| winlogon.exe | 333 | 1529 | 4 | 0.0578 |
| smss.exe | 333 | 799 | 3 | 0.0570 |
| system | 65 | 126 | 2 | 0.0561 |
| idle | 65 | 98 | 2 | 0.0539 |
| userinit.exe | 299 | 293 | 1 | 0.0519 |
| explorer.exe | 333 | 1880 | 15 | 0.0519 |
| wscript.exe | 598 | 598 | 2 | 0.0413 |
| gpscript.exe | 77 | 62 | 2 | 0.0285 |

Rule (same as ATLASv2) selects: `cmd.exe`, `csrss.exe`, `explorer.exe`, `idle`, `mantra.exe`, `python.exe`, `schtasks.exe`, `services.exe`, `smss.exe`, `svchost.exe`, `system`, `userinit.exe`, `wininit.exe`, `winlogon.exe`. Configured OpTC roots (config/research.yaml optc.lineage_roots, derived on the first five hosts and kept unchanged for the enlarged set, as pre-registered): `cmd.exe`, `csrss.exe`, `explorer.exe`, `mantra.exe`, `python.exe`, `services.exe`, `svchost.exe`, `wininit.exe`. MISMATCH.
