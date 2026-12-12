# v2 evidence layers on ATLASv2 at 1x

Sigma rules: SigmaHQ commit 05d1031f537e830b76da53bae2400c5814c89165, 1192 of 1193 process_creation rules evaluated, 25 fired anywhere. L2 seeds: [1, 2, 3, 4, 5]. Tiers: Medium+ >= 35, High+ >= 60. Allowlists alert at 100.

## Overall (pooled test processes, unobservable excluded)

| Variant | AP | Med+ recall | High+ recall | h1 FA/wk Med+ | h2 FA/wk Med+ | h1 FA/wk High+ | h2 FA/wk High+ |
|---|---|---|---|---|---|---|---|
| L1 | 0.068 | 0.062 | 0.037 | 0.0 | 0.0 | 0.0 | 0.0 |
| L2 | 0.091 +/- 0.004 | 0.000 +/- 0.000 | 0.000 +/- 0.000 | 0.0 +/- 0.0 | 0.0 +/- 0.0 | 0.0 +/- 0.0 | 0.0 +/- 0.0 |
| L1+L2 | 0.147 +/- 0.003 | 0.062 +/- 0.000 | 0.056 +/- 0.000 | 4.5 +/- 0.0 | 8.4 +/- 0.0 | 0.0 +/- 0.0 | 0.0 +/- 0.0 |
| L1+L2+L3 | 0.155 +/- 0.003 | 0.481 +/- 0.030 | 0.062 +/- 0.000 | 65.4 +/- 17.5 | 442.5 +/- 72.8 | 0.0 +/- 0.0 | 0.0 +/- 0.0 |
| allow_name | 0.258 | 0.331 | 0.331 | 0.0 | 8.4 | 0.0 | 8.4 |
| allow_pair | 0.240 | 0.400 | 0.400 | 0.0 | 33.6 | 0.0 | 33.6 |

## Medium+ / High+ recall per attack (observable attack processes)

| Attack | Obs | L1 | L2 | L1+L2 | L1+L2+L3 | allow_name | allow_pair |
|---|---|---|---|---|---|---|---|
| h1-s1 | 13 | 0.00 / 0.00 | 0.00 / 0.00 | 0.00 / 0.00 | 0.35 / 0.00 | 0.23 / 0.23 | 0.31 / 0.31 |
| h1-s2 | 7 | 0.00 / 0.00 | 0.00 / 0.00 | 0.00 / 0.00 | 0.43 / 0.00 | 0.43 / 0.43 | 0.57 / 0.57 |
| h1-s3 | 16 | 0.19 / 0.06 | 0.00 / 0.00 | 0.19 / 0.19 | 0.56 / 0.19 | 0.44 / 0.44 | 0.50 / 0.50 |
| h1-s4 | 20 | 0.10 / 0.10 | 0.00 / 0.00 | 0.10 / 0.10 | 0.46 / 0.10 | 0.25 / 0.25 | 0.35 / 0.35 |
| h1-m1 | 15 | 0.00 / 0.00 | 0.00 / 0.00 | 0.00 / 0.00 | 0.27 / 0.00 | 0.20 / 0.20 | 0.27 / 0.27 |
| h1-m2 | 7 | 0.00 / 0.00 | 0.00 / 0.00 | 0.00 / 0.00 | 0.43 / 0.00 | 0.43 / 0.43 | 0.57 / 0.57 |
| h1-m3 | 7 | 0.00 / 0.00 | 0.00 / 0.00 | 0.00 / 0.00 | 0.43 / 0.00 | 0.43 / 0.43 | 0.57 / 0.57 |
| h1-m4 | 7 | 0.14 / 0.00 | 0.00 / 0.00 | 0.14 / 0.00 | 0.57 / 0.14 | 0.29 / 0.29 | 0.43 / 0.43 |
| h1-m5 | 33 | 0.06 / 0.06 | 0.00 / 0.00 | 0.06 / 0.06 | 0.58 / 0.06 | 0.21 / 0.21 | 0.24 / 0.24 |
| h1-m6 | 11 | 0.18 / 0.09 | 0.00 / 0.00 | 0.18 / 0.18 | 0.64 / 0.18 | 0.45 / 0.45 | 0.55 / 0.55 |
| h2-m1 | 5 | 0.00 / 0.00 | 0.00 / 0.00 | 0.00 / 0.00 | 0.60 / 0.00 | 0.40 / 0.40 | 0.40 / 0.40 |
| h2-m2 | 5 | 0.00 / 0.00 | 0.00 / 0.00 | 0.00 / 0.00 | 0.56 / 0.00 | 0.40 / 0.40 | 0.40 / 0.40 |
| h2-m3 | 4 | 0.00 / 0.00 | 0.00 / 0.00 | 0.00 / 0.00 | 0.25 / 0.00 | 0.50 / 0.50 | 0.50 / 0.50 |
| h2-m4 | 3 | 0.00 / 0.00 | 0.00 / 0.00 | 0.00 / 0.00 | 0.67 / 0.00 | 0.67 / 0.67 | 0.67 / 0.67 |
| h2-m5 | 3 | 0.00 / 0.00 | 0.00 / 0.00 | 0.00 / 0.00 | 0.40 / 0.00 | 0.67 / 0.67 | 0.67 / 0.67 |
| h2-m6 | 4 | 0.00 / 0.00 | 0.00 / 0.00 | 0.00 / 0.00 | 0.25 / 0.00 | 0.50 / 0.50 | 0.50 / 0.50 |

## Top 10 Sigma rules by benign fire count

| Rule | Level | Train | Calibrate | Test bg | Attack procs | Benign in captures |
|---|---|---|---|---|---|---|
| Potential Network Sniffing Activity Using Network Tools | medium | 5 | 2 | 3 | 0 | 17 |
| Potential Persistence Attempt Via Run Keys Using Reg.EXE | medium | 4 | 1 | 0 | 0 | 0 |
| Direct Autorun Keys Modification | medium | 4 | 1 | 0 | 0 | 0 |
| Start Windows Service Via Net.EXE | low | 2 | 0 | 2 | 0 | 8 |
| Potential Configuration And Service Reconnaissance Via Reg.EXE | medium | 2 | 1 | 0 | 0 | 0 |
| Use Short Name Path in Image | medium | 3 | 0 | 0 | 0 | 0 |
| Start of NT Virtual DOS Machine | medium | 1 | 0 | 0 | 0 | 0 |
| Potential Suspicious Browser Launch From Document Reader Process | medium | 0 | 1 | 0 | 0 | 0 |
| Suspicious MSHTA Child Process | high | 0 | 0 | 0 | 2 | 0 |
| Suspicious Microsoft Office Child Process | high | 0 | 0 | 0 | 4 | 0 |

## Every Sigma rule that fired

| Rule | Level | Train | Calibrate | Test bg | Attack procs | Benign in captures |
|---|---|---|---|---|---|---|
| Potential Network Sniffing Activity Using Network Tools | medium | 5 | 2 | 3 | 0 | 17 |
| Potential Persistence Attempt Via Run Keys Using Reg.EXE | medium | 4 | 1 | 0 | 0 | 0 |
| Direct Autorun Keys Modification | medium | 4 | 1 | 0 | 0 | 0 |
| Start Windows Service Via Net.EXE | low | 2 | 0 | 2 | 0 | 8 |
| Potential Configuration And Service Reconnaissance Via Reg.EXE | medium | 2 | 1 | 0 | 0 | 0 |
| Use Short Name Path in Image | medium | 3 | 0 | 0 | 0 | 0 |
| Start of NT Virtual DOS Machine | medium | 1 | 0 | 0 | 0 | 0 |
| Potential Suspicious Browser Launch From Document Reader Process | medium | 0 | 1 | 0 | 0 | 0 |
| Suspicious MSHTA Child Process | high | 0 | 0 | 0 | 2 | 0 |
| Suspicious Microsoft Office Child Process | high | 0 | 0 | 0 | 4 | 0 |
| PowerShell Base64 Encoded FromBase64String Cmdlet | high | 0 | 0 | 0 | 2 | 0 |
| Malicious Base64 Encoded PowerShell Keywords in Command Lines | high | 0 | 0 | 0 | 2 | 0 |
| Potential PowerShell Command Line Obfuscation | high | 0 | 0 | 0 | 2 | 0 |
| Gzip Archive Decode Via PowerShell | medium | 0 | 0 | 0 | 2 | 0 |
| PowerShell Download and Execution Cradles | high | 0 | 0 | 0 | 2 | 0 |
| PowerShell Download Pattern | medium | 0 | 0 | 0 | 2 | 0 |
| Suspicious Execution of Powershell with Base64 | medium | 0 | 0 | 0 | 2 | 0 |
| Base64 Encoded PowerShell Command Detected | high | 0 | 0 | 0 | 2 | 0 |
| Suspicious FromBase64String Usage On Gzip Archive - Process Creation | medium | 0 | 0 | 0 | 2 | 0 |
| Suspicious PowerShell Invocations - Specific - ProcessCreation | medium | 0 | 0 | 0 | 2 | 0 |
| Non Interactive PowerShell Process Spawned | low | 0 | 0 | 0 | 6 | 0 |
| Suspicious PowerShell Download and Execute Pattern | high | 0 | 0 | 0 | 2 | 0 |
| Suspicious PowerShell Parent Process | high | 0 | 0 | 0 | 4 | 0 |
| Potentially Suspicious Regsvr32 HTTP/FTP Pattern | medium | 0 | 0 | 0 | 3 | 0 |
| Potentially Suspicious Child Process Of Regsvr32 | high | 0 | 0 | 0 | 2 | 0 |
