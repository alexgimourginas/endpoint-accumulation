# Lineage breaks in the ATLASv2 attacks

Labeled observable attack process creations joined by their recorded parent links (Sysmon GUID, or the live process with the parent pid when Sysmon logged the zero GUID). A break is an attack process whose parent is not an earlier attack process; each break starts a new connected component. Break 1 is the foothold. No log is changed.

Most later breaks are processes REAPr labels through data flow (files and sockets the attack touched), whose own parents started before the capture: audio, Office, licensing and task hosts. The processes the attacker actually spawns (browser plug-in, cmd, payload) are linked by Sysmon's own GUIDs.

| Attack | Attack processes (without conhost) | conhost.exe left out | Components |
|---|---|---|---|
| h1-m1 | 11 | 4 | 5 |
| h1-m2 | 6 | 1 | 2 |
| h1-m3 | 6 | 1 | 2 |
| h1-m4 | 6 | 1 | 3 |
| h1-m5 | 26 | 7 | 12 |
| h1-m6 | 9 | 2 | 4 |
| h1-s1 | 11 | 2 | 7 |
| h1-s2 | 6 | 1 | 2 |
| h1-s3 | 15 | 1 | 7 |
| h1-s4 | 14 | 6 | 7 |
| h2-m1 | 4 | 1 | 1 |
| h2-m2 | 4 | 1 | 1 |
| h2-m3 | 3 | 1 | 1 |
| h2-m4 | 2 | 1 | 1 |
| h2-m5 | 2 | 1 | 1 |
| h2-m6 | 3 | 1 | 1 |

## How later breaks start (all attacks, breaks after the foothold)

| Parent of the breaking process | Breaks |
|---|---|
| unknown (started before the capture) | 33 |
| service (services.exe) | 2 |
| service host (svchost.exe) | 2 |
| non-attack process (wininit.exe) | 1 |
| non-attack process (userinit.exe) | 1 |
| non-attack process (wsqmcons.exe) | 1 |
| non-attack process (werfault.exe) | 1 |

## Is a break conspicuous? Evidence on the process that starts it

| Group | Processes | Any Sigma rule | Any novelty key | Mean novelty keys (0-3) |
|---|---|---|---|---|
| break processes | 57 | 0.000 | 0.246 | 0.51 |
| non-break attack processes | 103 | 0.097 | 0.515 | 1.09 |
| benign test processes | 22550 | 0.000 | 0.003 | 0.01 |

For scale: 0.965 of benign test process creations also start a new lineage (parent is a root or was started before the stream), so starting a new lineage is not unusual by itself; only the evidence on the new process can make it stand out.

Sysmon in ATLASv2 records only process creation and termination (EID 1, 5), so scheduled task, WMI and service creation show up only through the parent image and the child's command line and Sigma matches, not as their own events.

## Every break

### h1-m1

| # | +s | Process | Sysmon ParentImage | Parent pid | How | Sigma | Novelty keys |
|---|---|---|---|---|---|---|---|
| 1 | 0 | cmd.exe | - | 1544 | unknown (started before the capture) | - | 0 |
| 2 | 11 | firefox.exe | - | 1544 | unknown (started before the capture) | - | 0 |
| 3 | 63 | cmd.exe | - | 1544 | unknown (started before the capture) | - | 0 |
| 4 | 1763 | excel.exe | - | 1544 | unknown (started before the capture) | - | 0 |
| 5 | 4870 | audiodg.exe | - | 844 | unknown (started before the capture) | - | 0 |

### h1-m2

| # | +s | Process | Sysmon ParentImage | Parent pid | How | Sigma | Novelty keys |
|---|---|---|---|---|---|---|---|
| 1 | 0 | firefox.exe | - | 1576 | unknown (started before the capture) | - | 0 |
| 2 | 925 | audiodg.exe | - | 848 | unknown (started before the capture) | - | 0 |

### h1-m3

| # | +s | Process | Sysmon ParentImage | Parent pid | How | Sigma | Novelty keys |
|---|---|---|---|---|---|---|---|
| 1 | 0 | firefox.exe | - | 1580 | unknown (started before the capture) | - | 0 |
| 2 | 1289 | audiodg.exe | - | 848 | unknown (started before the capture) | - | 0 |

### h1-m4

| # | +s | Process | Sysmon ParentImage | Parent pid | How | Sigma | Novelty keys |
|---|---|---|---|---|---|---|---|
| 1 | 0 | firefox.exe | - | 1596 | unknown (started before the capture) | - | 0 |
| 2 | 226 | excel.exe | - | 1596 | unknown (started before the capture) | - | 0 |
| 3 | 912 | winword.exe | - | 1596 | unknown (started before the capture) | - | 1 |

### h1-m5

| # | +s | Process | Sysmon ParentImage | Parent pid | How | Sigma | Novelty keys |
|---|---|---|---|---|---|---|---|
| 1 | 0 | firefox.exe | - | 1680 | unknown (started before the capture) | - | 0 |
| 2 | 206 | excel.exe | - | 1680 | unknown (started before the capture) | - | 0 |
| 3 | 585 | winword.exe | - | 1680 | unknown (started before the capture) | - | 1 |
| 4 | 604 | mshta.exe | - | 648 | unknown (started before the capture) | - | 3 |
| 5 | 898 | winword.exe | - | 1680 | unknown (started before the capture) | - | 1 |
| 6 | 904 | mshta.exe | - | 648 | unknown (started before the capture) | - | 0 |
| 7 | 1089 | lsass.exe | wininit.exe | 424 | non-attack process (wininit.exe) | - | 0 |
| 8 | 1089 | taskhost.exe | services.exe | 480 | service (services.exe) | - | 0 |
| 9 | 1089 | explorer.exe | userinit.exe | 1492 | non-attack process (userinit.exe) | - | 0 |
| 10 | 1184 | dllhost.exe | - | 652 | service host (svchost.exe) | - | 0 |
| 11 | 1394 | osppsvc.exe | - | 480 | service (services.exe) | - | 0 |
| 12 | 1409 | mshta.exe | - | 652 | service host (svchost.exe) | - | 0 |

### h1-m6

| # | +s | Process | Sysmon ParentImage | Parent pid | How | Sigma | Novelty keys |
|---|---|---|---|---|---|---|---|
| 1 | 0 | firefox.exe | - | 1596 | unknown (started before the capture) | - | 0 |
| 2 | 198 | excel.exe | - | 1596 | unknown (started before the capture) | - | 0 |
| 3 | 853 | winword.exe | - | 1596 | unknown (started before the capture) | - | 0 |
| 4 | 863 | eqnedt32.exe | - | 648 | unknown (started before the capture) | - | 3 |

### h1-s1

| # | +s | Process | Sysmon ParentImage | Parent pid | How | Sigma | Novelty keys |
|---|---|---|---|---|---|---|---|
| 1 | 0 | firefox.exe | firefox.exe | 2192 | unknown (started before the capture) | - | 0 |
| 2 | 93 | cmd.exe | - | 1596 | unknown (started before the capture) | - | 0 |
| 3 | 366 | audiodg.exe | - | 848 | unknown (started before the capture) | - | 0 |
| 4 | 426 | taskhost.exe | - | 484 | unknown (started before the capture) | - | 0 |
| 5 | 786 | plugin-container.exe | firefox.exe | 2192 | unknown (started before the capture) | - | 3 |
| 6 | 897 | excel.exe | - | 1596 | unknown (started before the capture) | - | 0 |
| 7 | 899 | osppsvc.exe | - | 484 | unknown (started before the capture) | - | 1 |

### h1-s2

| # | +s | Process | Sysmon ParentImage | Parent pid | How | Sigma | Novelty keys |
|---|---|---|---|---|---|---|---|
| 1 | 0 | firefox.exe | - | 1664 | unknown (started before the capture) | - | 0 |
| 2 | 1514 | audiodg.exe | - | 852 | unknown (started before the capture) | - | 0 |

### h1-s3

| # | +s | Process | Sysmon ParentImage | Parent pid | How | Sigma | Novelty keys |
|---|---|---|---|---|---|---|---|
| 1 | 0 | firefox.exe | - | 1604 | unknown (started before the capture) | - | 0 |
| 2 | 124 | taskhost.exe | - | 484 | unknown (started before the capture) | - | 0 |
| 3 | 125 | schtasks.exe | wsqmcons.exe | 5488 | non-attack process (wsqmcons.exe) | - | 0 |
| 4 | 626 | dllhost.exe | - | 648 | unknown (started before the capture) | - | 0 |
| 5 | 636 | winword.exe | - | 1604 | unknown (started before the capture) | - | 1 |
| 6 | 642 | eqnedt32.exe | - | 648 | unknown (started before the capture) | - | 3 |
| 7 | 814 | eqnedt32.exe | - | 648 | unknown (started before the capture) | - | 0 |

### h1-s4

| # | +s | Process | Sysmon ParentImage | Parent pid | How | Sigma | Novelty keys |
|---|---|---|---|---|---|---|---|
| 1 | 0 | cmd.exe | - | 1592 | unknown (started before the capture) | - | 0 |
| 2 | 8 | cmd.exe | - | 1592 | unknown (started before the capture) | - | 0 |
| 3 | 24 | firefox.exe | - | 1592 | unknown (started before the capture) | - | 0 |
| 4 | 946 | winword.exe | - | 1592 | unknown (started before the capture) | - | 0 |
| 5 | 1047 | winword.exe | werfault.exe | 528 | non-attack process (werfault.exe) | - | 1 |
| 6 | 1173 | winword.exe | - | 1592 | unknown (started before the capture) | - | 0 |
| 7 | 1229 | mshta.exe | - | 644 | unknown (started before the capture) | - | 3 |

### h2-m1

| # | +s | Process | Sysmon ParentImage | Parent pid | How | Sigma | Novelty keys |
|---|---|---|---|---|---|---|---|
| 1 | 0 | explorer.exe | userinit.exe | 1532 | non-attack process (userinit.exe) | - | 0 |

### h2-m2

| # | +s | Process | Sysmon ParentImage | Parent pid | How | Sigma | Novelty keys |
|---|---|---|---|---|---|---|---|
| 1 | 0 | explorer.exe | userinit.exe | 1532 | non-attack process (userinit.exe) | - | 2 |

### h2-m3

| # | +s | Process | Sysmon ParentImage | Parent pid | How | Sigma | Novelty keys |
|---|---|---|---|---|---|---|---|
| 1 | 0 | firefox.exe | - | 1568 | unknown (started before the capture) | - | 0 |

### h2-m4

| # | +s | Process | Sysmon ParentImage | Parent pid | How | Sigma | Novelty keys |
|---|---|---|---|---|---|---|---|
| 1 | 0 | payload.exe | firefox.exe | 3252 | unknown (started before the capture) | - | 3 |

### h2-m5

| # | +s | Process | Sysmon ParentImage | Parent pid | How | Sigma | Novelty keys |
|---|---|---|---|---|---|---|---|
| 1 | 0 | payload.exe | firefox.exe | 4000 | unknown (started before the capture) | - | 3 |

### h2-m6

| # | +s | Process | Sysmon ParentImage | Parent pid | How | Sigma | Novelty keys |
|---|---|---|---|---|---|---|---|
| 1 | 0 | firefox.exe | - | 1648 | unknown (started before the capture) | - | 0 |

