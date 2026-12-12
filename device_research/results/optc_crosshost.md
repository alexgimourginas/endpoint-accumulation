# OpTC: do the labeled attacks move between hosts? (first look)

Flows are eCAR FLOW START and OPEN events aggregated per process, direction, source and destination address, destination port and protocol. Analysis only.

## Host addresses

| Host | Address |
|---|---|
| sysclient0051 | 10.20.3.231, 10.50.0.151, 142.20.56.52 |
| sysclient0201 | 10.20.4.133, 10.50.1.51, 142.20.56.202 |
| sysclient0351 | 10.20.5.35, 10.50.1.201, 142.20.57.96 |
| sysclient0402 | 10.20.5.88, 10.50.2.2, 142.20.57.147 |
| sysclient0501 | 10.20.5.191, 10.50.2.101, 142.20.57.246 |

## Flows of labeled attack processes (connections)

| Scenario | Host | Direction | Remote side | Connections |
|---|---|---|---|---|
| sc1 | sysclient0201 | outbound | downloaded host sysclient0402 | 1 |
| sc1 | sysclient0201 | outbound | external | 1881 |
| sc1 | sysclient0201 | outbound | other internal | 3 |
| sc1 | sysclient0402 | outbound | external | 494 |
| sc1 | sysclient0402 | outbound | other internal | 1 |
| sc2 | sysclient0501 | inbound | external | 678 |
| sc2 | sysclient0501 | inbound | loopback | 6 |
| sc2 | sysclient0501 | outbound | downloaded host sysclient0201 | 2 |
| sc2 | sysclient0501 | outbound | downloaded host sysclient0402 | 2 |
| sc2 | sysclient0501 | outbound | external | 747 |
| sc2 | sysclient0501 | outbound | loopback | 4 |
| sc2 | sysclient0501 | outbound | other internal | 425 |
| sc3 | sysclient0051 | outbound | external | 123 |
| sc3 | sysclient0351 | outbound | external | 17 |

## Top destination ports of attack flows (loopback left out)

| Scenario | Host | Remote side | Port | Connections |
|---|---|---|---|---|
| sc1 | sysclient0201 | external | 80 | 1881 |
| sc2 | sysclient0501 | external | None | 678 |
| sc2 | sysclient0501 | external | 443 | 609 |
| sc1 | sysclient0402 | external | 80 | 494 |
| sc2 | sysclient0501 | other internal | 135 | 159 |
| sc2 | sysclient0501 | external | 80 | 126 |
| sc3 | sysclient0051 | external | 8080 | 121 |
| sc2 | sysclient0501 | other internal | 389 | 94 |
| sc2 | sysclient0501 | other internal | 49724 | 27 |
| sc2 | sysclient0501 | other internal | 49725 | 25 |
| sc2 | sysclient0501 | other internal | 49722 | 17 |
| sc2 | sysclient0501 | other internal | 49727 | 17 |
| sc2 | sysclient0501 | other internal | 49723 | 14 |
| sc2 | sysclient0501 | other internal | 49726 | 13 |
| sc3 | sysclient0351 | external | 8080 | 10 |
| sc3 | sysclient0351 | external | 80 | 7 |
| sc2 | sysclient0501 | other internal | 49728 | 6 |
| sc2 | sysclient0501 | other internal | 49721 | 6 |
| sc2 | sysclient0501 | other internal | 49720 | 5 |
| sc2 | sysclient0501 | external | 8080 | 5 |
| sc2 | sysclient0501 | other internal | 3389 | 4 |
| sc2 | sysclient0501 | other internal | 49730 | 4 |
| sc2 | sysclient0501 | other internal | 49729 | 4 |
| sc2 | sysclient0501 | other internal | 49154 | 4 |
| sc2 | sysclient0501 | other internal | 80 | 3 |
| sc1 | sysclient0201 | other internal | 80 | 3 |
| sc2 | sysclient0501 | external | 9999 | 3 |
| sc2 | sysclient0501 | other internal | 49670 | 2 |
| sc3 | sysclient0051 | external | 80 | 2 |
| sc2 | sysclient0501 | other internal | 49719 | 2 |
| sc2 | sysclient0501 | other internal | 49184 | 2 |
| sc2 | sysclient0501 | external | 53 | 2 |
| sc2 | sysclient0501 | other internal | 53 | 1 |
| sc2 | sysclient0501 | other internal | 49733 | 1 |
| sc2 | sysclient0501 | other internal | 49732 | 1 |
| sc2 | sysclient0501 | other internal | 49731 | 1 |
| sc1 | sysclient0201 | downloaded host sysclient0402 | 49666 | 1 |
| sc2 | sysclient0501 | other internal | 49718 | 1 |
| sc2 | sysclient0501 | other internal | 49717 | 1 |
| sc1 | sysclient0402 | other internal | 49665 | 1 |

## Flow-matched links to other downloaded hosts

An outbound flow of a labeled process to another downloaded host, matched to inbound flows on that host from the sender's address to the same port within 5 s. Labeled descendants: labeled processes on the target that are the receiving process or created by it within 60 min. WMI and service control run the payload through an already running wmiprvse.exe or services.exe, so the time-proximity columns are the informative ones.

| Scenario | From | Sender image | To | Port | Connections | First | Receiver images | Labeled descendants | Labeled within 60 s | New processes on target within 60 s |
|---|---|---|---|---|---|---|---|---|---|---|
| sc1 | sysclient0201 | powershell.exe | sysclient0402 | 49666 | 1 | 2019-09-23 17:23:31 | svchost.exe | 0 | 2 | TiWorker.exe, TrustedInstaller.exe, cmd.exe, conhost.exe, powershell.exe, taskhostw.exe |
| sc2 | sysclient0501 | powershell.exe | sysclient0201 | 135 | 1 | 2019-09-24 15:09:39 | svchost.exe | 0 | 0 | cmd.exe, conhost.exe |
| sc2 | sysclient0501 | powershell.exe | sysclient0201 | 49726 | 1 | 2019-09-24 15:09:39 | services.exe | 0 | 0 | cmd.exe, conhost.exe |
| sc2 | sysclient0501 | powershell.exe | sysclient0402 | 135 | 1 | 2019-09-24 15:11:00 | svchost.exe | 0 | 0 | AcroRd32.exe, PING.EXE, cmd.exe, conhost.exe, taskkill.exe |
| sc2 | sysclient0501 | powershell.exe | sysclient0402 | 49722 | 1 | 2019-09-24 15:11:00 | services.exe | 0 | 0 | AcroRd32.exe, PING.EXE, cmd.exe, conhost.exe, taskkill.exe |

## Connections into each attacked host from other downloaded hosts, up to 10 min before its first labeled process

| To | From | Port | Connections | Seconds before | Receiver image | Sender images | Sender labeled |
|---|---|---|---|---|---|---|---|
| sysclient0402 | sysclient0201 | 135 | 4 | 229 | svchost.exe | svchost.exe | False |
