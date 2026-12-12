# Process lineage on ATLASv2 and lineage roots

## Parent links

Sysmon in ATLASv2 often could not resolve a new process's parent: it logged the zero ParentProcessGuid and ParentImage `-` (98% of h1 benign process creations, 25% of h2). ParentProcessId is always present, so the parent is taken from the GUID when recorded, otherwise from the live process with that pid (created earlier in the capture and not yet terminated by EID 5). `none`: the parent was started before the capture began (on h2, almost all of these are children of the Carbon Black sensor repmgr.exe, itself a root).

| Host / part | guid | pid | none |
|---|---|---|---|
| h1 / attack | 0.070 | 0.029 | 0.901 |
| h1 / calibrate | 0.013 | 0.987 | 0.000 |
| h1 / test_background | 0.007 | 0.993 | 0.000 |
| h1 / train | 0.025 | 0.968 | 0.007 |
| h2 / attack | 0.165 | 0.309 | 0.527 |
| h2 / calibrate | 0.016 | 0.000 | 0.984 |
| h2 / test_background | 0.021 | 0.539 | 0.440 |
| h2 / train | 0.026 | 0.000 | 0.974 |

Labeled attack process creations: guid 80, none 70, pid 10.

## Root profile on the train days (23544 process creations)

descendant share: share of train process creations that descend from a process of this image. Links are those resolved above, before any root cut.

| Image | Processes | Children | Distinct child images | Descendant share | Max descendants |
|---|---|---|---|---|---|
| smss.exe | 3 | 7 | 5 | 0.4879 | 11486 |
| wininit.exe | 1 | 3 | 3 | 0.4757 | 11199 |
| services.exe | 1 | 168 | 27 | 0.4755 | 11195 |
| repmgr.exe | 1 | 10677 | 4 | 0.4535 | 10677 |
| svchost.exe | 93 | 236 | 11 | 0.0120 | 129 |
| winlogon.exe | 1 | 2 | 2 | 0.0074 | 175 |
| userinit.exe | 1 | 1 | 1 | 0.0073 | 173 |
| explorer.exe | 33 | 68 | 14 | 0.0073 | 172 |
| sublime_text.exe | 11 | 11 | 2 | 0.0058 | 55 |
| plugin_host.exe | 10 | 63 | 1 | 0.0054 | 54 |
| cmd.exe | 84 | 85 | 5 | 0.0048 | 10 |
| csrss.exe | 2 | 105 | 1 | 0.0045 | 67 |
| firefox.exe | 64 | 50 | 4 | 0.0037 | 39 |
| discordsetup.exe | 3 | 3 | 1 | 0.0037 | 48 |
| update.exe | 6 | 11 | 2 | 0.0037 | 47 |
| discord.exe | 50 | 76 | 5 | 0.0032 | 34 |
| taskeng.exe | 70 | 70 | 1 | 0.0030 | 1 |
| searchindexer.exe | 1 | 62 | 2 | 0.0026 | 62 |
| msoxmled.exe | 13 | 11 | 1 | 0.0010 | 3 |
| sdiagnhost.exe | 2 | 14 | 3 | 0.0009 | 11 |
| tshark.exe | 5 | 15 | 1 | 0.0006 | 3 |
| iexplore.exe | 24 | 13 | 1 | 0.0006 | 2 |
| pip.exe | 10 | 10 | 1 | 0.0005 | 3 |
| csc.exe | 8 | 8 | 1 | 0.0003 | 1 |
| winword.exe | 9 | 4 | 2 | 0.0003 | 2 |
| wsqmcons.exe | 6 | 6 | 1 | 0.0003 | 1 |
| wmplayer.exe | 2 | 2 | 2 | 0.0002 | 5 |
| setup_wm.exe | 1 | 3 | 2 | 0.0002 | 4 |
| dw20.exe | 4 | 3 | 1 | 0.0001 | 1 |
| sublime text build 3211 setup.exe | 2 | 2 | 1 | 0.0001 | 3 |

## Roots

Rule: descendant share at least 0.05 or at least 10 distinct child images. It selects: `explorer.exe`, `repmgr.exe`, `services.exe`, `smss.exe`, `svchost.exe`, `wininit.exe`.

Configured roots (config/device.yaml `lineage.roots`): `explorer.exe`, `repmgr.exe`, `services.exe`, `smss.exe`, `svchost.exe`, `wininit.exe`. They match the rule.

userinit.exe and winlogon.exe sit above explorer.exe but start only one or two child images, so the rule leaves them out; explorer.exe being a root already stops inheritance below them.
