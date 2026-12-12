# Windows-APT 2025: dataset profile

102011 rows in 16 per-period CSVs, 2024-10-28 to 2024-12-22. 36 scenarios in the manifest. No detector was run.

## What a row is

Every row is a Wazuh alert: an event that fired a Wazuh rule (Sysmon, Security, System, Application channels) or a Wazuh file integrity (syscheck) record. Events that fired no rule are not in the release. So there is no complete benign stream per host, and benign-rate calibration (alert budgets per host-week, first-seen novelty) cannot be done the way it is on ATLASv2.

| Host (Wazuh agent) | Rows | First | Last |
|---|---|---|---|
| DESKTOP-DS4FBF4 | 3435 | 2024-10-29 18:23:24 | 2024-12-10 20:54:27 |
| Maryam | 962 | 2024-10-28 08:51:44 | 2024-12-22 16:33:38 |
| agent1 | 17665 | 2024-12-01 18:33:19 | 2024-12-22 14:45:41 |
| wazuh-agent | 23772 | 2024-11-07 07:22:08 | 2024-12-09 20:44:19 |
| window-agent3 | 56177 | 2024-11-25 20:23:44 | 2024-12-22 14:45:41 |

`Maryam` is the Wazuh manager, not an attack endpoint (release README).

| Channel | Rows |
|---|---|
| Microsoft-Windows-Sysmon/Operational | 57634 |
| Application | 23103 |
| none (Wazuh syscheck or manager) | 11410 |
| System | 5983 |
| Security | 3881 |

## Sysmon EID 1 (process creation)

20814 rows. Command line on 20814, parent image on 20772, process GUID on 20814, a Wazuh MITRE tag on 20698. Paths and command lines are JSON-escaped in the export; the loader unescapes them. Timestamps come from the Windows systemTime (the eventdata utcTime column is damaged in about half the rows).

| Host | EID 1 rows |
|---|---|
| window-agent3 | 15581 |
| wazuh-agent | 4677 |
| DESKTOP-DS4FBF4 | 556 |

Top parents: splunkd.exe (7869), cmd.exe (6527), net.exe (2536), powershell.exe (1828), wazuh-agent.exe (1393), wscript.exe (193), caldera-agent3.exe (104), svchost.exe (56), sedlauncher.exe (47), vmtoolsd.exe (43). `splunkd.exe` and `caldera-agent3.exe` are the Caldera agent under a masquerading name.

Wazuh rule levels on EID 1: 3: 10471, 4: 8098, 6: 940, 10: 655, 12: 557, 14: 93.

## How attacks are labeled

There is no per-event ground truth. Two signals exist:
- the Wazuh rule's MITRE technique tag on each alert (detector output, not a label);
- the v4 supplement's derived `Scenario_ID` per row, computed from those MITRE tags plus episode context, with an attribution strength. The supplement warns that using it with technique features is circular.

The loader sets `label` to `attack` for UNIQUE-MATCH or NARROWED attribution, `attack_weak` for SHARED-WEAK and `unlabeled` otherwise, with `attack_name` = scenario id. No row is known benign.

| EID 1 attribution | Rows |
|---|---|
| SHARED-WEAK | 19118 |
| NARROWED | 1542 |
| UNRESOLVED | 110 |
| UNIQUE-MATCH | 44 |

EID 1 rows map to 13 scenarios at any strength; with strong attribution: S34 (1570), S07 (11), S35 (2), S28 (2), S36 (1).

## Never-seen executables or built-in tools

85 distinct images across all EID 1 rows.

| Image class | Processes | Distinct images |
|---|---|---|
| built_in | 20341 | 63 |
| windows_other | 62 | 2 |
| dropped | 411 | 20 |

built_in: System32, SysWOW64, .NET Framework, Program Files, Defender platform. dropped: anything under Users, Temp or Windows\Temp, or elsewhere outside Windows.

| Dropped image | Processes | First seen |
|---|---|---|
| `c:\users\mari\appdata\roaming\updater.exe` | 78 | 2024-11-25 23:35:49 |
| `c:\windows\temp\xordump.exe` | 49 | 2024-11-09 11:29:35 |
| `c:\users\mari\appdata\local\temp\t1036.003_masquerading.docx.exe` | 37 | 2024-11-25 23:42:07 |
| `c:\users\mari\appdata\local\temp\t1036.003_masquerading.pdf.exe` | 37 | 2024-11-25 23:42:09 |
| `c:\users\mari\appdata\local\temp\t1036.003_masquerading.ps1.exe` | 35 | 2024-11-25 23:42:11 |
| `c:\windows\temp\debug.exe` | 33 | 2024-11-08 07:22:02 |
| `c:\users\maryam\appdata\roaming\updater.exe` | 26 | 2024-11-07 09:19:39 |
| `c:\programdata\cmd.exe` | 25 | 2024-11-07 09:33:20 |
| `c:\lsm.exe` | 12 | 2024-11-07 17:06:55 |
| `c:\users\mari\appdata\local\temp\t1106.exe` | 12 | 2024-12-04 00:31:02 |
| `c:\users\maryam\appdata\local\temp\t1036.003_masquerading.pdf.exe` | 11 | 2024-11-07 09:32:27 |
| `c:\users\maryam\appdata\local\temp\t1036.003_masquerading.ps1.exe` | 11 | 2024-11-07 09:32:30 |
| `c:\users\maryam\appdata\local\temp\t1036.003_masquerading.docx.exe` | 11 | 2024-11-07 09:32:27 |
| `c:\windows\temp\lsass.exe` | 9 | 2024-11-07 17:08:45 |
| `c:\users\mari\appdata\roaming\notepad.exe` | 8 | 2024-12-03 12:23:08 |
| `c:\users\maryam\67baa5_gup.exe` | 6 | 2024-12-04 00:29:51 |
| `c:\users\mari\appdata\local\temp\svchost.exe` | 5 | 2024-11-25 23:23:21 |
| `c:\users\maryam\externalpayloads\gpginstall.exe` | 3 | 2024-12-06 19:46:29 |
| `c:\users\maryam\appdata\roaming\notepad.exe` | 2 | 2024-11-07 17:07:51 |
| `c:\users\maryam\appdata\local\temp\t1106.exe` | 1 | 2024-12-04 00:31:35 |
