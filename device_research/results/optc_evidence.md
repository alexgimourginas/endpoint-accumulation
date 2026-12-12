# Evidence on OpTC

## Sigma fields from eCAR

Share of OpTC process creations with a value for each field the Sigma backend can query.

| Sigma field | Share with a value |
|---|---|
| Image | 1.000 |
| CommandLine | 1.000 |
| ParentImage | 0.994 |
| ParentCommandLine | 0.987 |
| User | 1.000 |
| IntegrityLevel | 0.000 |
| ProcessId | 1.000 |
| ParentProcessId | 1.000 |
| ProcessGuid | 1.000 |
| OriginalFileName | 0.000 |
| Description | 0.000 |
| Product | 0.000 |
| Company | 0.000 |
| FileVersion | 0.000 |
| Hashes | 0.000 |
| CurrentDirectory | 0.000 |
| LogonId | 0.000 |
| ParentUser | 0.988 |
| TerminalSessionId | 0.000 |

Missing entirely in eCAR: Company, CurrentDirectory, Description, FileVersion, Hashes, IntegrityLevel, LogonId, OriginalFileName, Product, TerminalSessionId. Of 1192 converted process_creation rules, 680 reference at least one missing field (an OR branch on such a field can still match through another field), and 11 reference only missing fields and can never fire on OpTC.

## Rules that fired

| Rule | Train | Test background | Attack |
|---|---|---|---|
| Execution Of Non-Existing File | 51229 | 58817 | 20 |
| Local Accounts Discovery | 7484 | 6211 | 8 |
| Process Creation Using Sysnative Folder | 14967 | 12422 | 0 |
| Group Membership Reconnaissance Via Whoami.EXE | 0 | 0 | 8 |
| HackTool - Empire PowerShell Launch Parameters | 0 | 2 | 7 |
| Suspicious Execution of Powershell with Base64 | 11 | 8 | 6 |
| Non Interactive PowerShell Process Spawned | 11 | 5 | 6 |
| Recon Command Output Piped To Findstr.EXE | 6806 | 5573 | 0 |
| User Added to Local Administrators Group | 0 | 0 | 3 |
| Whoami.EXE Execution Anomaly | 0 | 0 | 2 |
| User Added to Remote Desktop Users Group | 0 | 2 | 1 |
| HackTool - Empire PowerShell UAC Bypass | 0 | 1 | 1 |
| Unusual Parent Process For Cmd.EXE | 0 | 0 | 1 |
| Dynamic .NET Compilation Via Csc.EXE | 5 | 0 | 1 |
| Suspicious Microsoft Office Child Process | 0 | 0 | 1 |
| Potential RDP Tunneling Via Plink | 0 | 0 | 1 |
| Abused Debug Privilege by Arbitrary Parent Processes | 0 | 0 | 1 |
| Potential Remote Desktop Tunneling | 0 | 0 | 1 |
| Windows Shell/Scripting Processes Spawning Suspicious Programs | 0 | 0 | 1 |
| Potential WMI Lateral Movement WmiPrvSE Spawned PowerShell | 0 | 0 | 1 |
| System File Execution Location Anomaly | 144 | 323 | 0 |
| Python Inline Command Execution | 103 | 208 | 0 |
| Potentially Suspicious GoogleUpdate Child Process | 9 | 70 | 0 |
| Conhost Spawned By Uncommon Parent Process | 5 | 61 | 0 |
| Windows Processes Suspicious Parent Directory | 60 | 59 | 0 |
| Execution of Suspicious File Type Extension | 21 | 20 | 0 |
| Uncommon Svchost Parent Process | 37 | 19 | 0 |
| Potentially Suspicious Child Processes Spawned by ConHost | 0 | 9 | 0 |
| Suspicious PowerShell Parameter Substring | 0 | 6 | 0 |
| Suspicious Process Parents | 8 | 6 | 0 |
| Verclsid.exe Runs COM Object | 3 | 2 | 0 |
| Potential Meterpreter/CobaltStrike Activity | 0 | 1 | 0 |
| Suspicious Userinit Child Process | 1 | 1 | 0 |
| Uncommon Userinit Child Process | 1 | 1 | 0 |
| File Deletion Via Del | 7 | 0 | 0 |
| Read Contents From Stdin Via Cmd.EXE | 21 | 0 | 0 |
| Change PowerShell Policies to an Insecure Level | 11 | 0 | 0 |
| Potential Lateral Movement via Windows Remote Shell | 11 | 0 | 0 |

## How often each source scores (points above 0, mean over seeds)

Autoencoder features: hashed command-line, image and parent tokens plus counts of the process's own actions in its first minute: file_create, file_delete, file_modify, file_read, file_rename, file_write, flow_message, flow_open, flow_start, module_load, process_create, process_open, reg_add, reg_edit, reg_remove, shell_command, task_create, task_start, thread_create, thread_remote_create.

| Source | Train (OOF) | Test background | Attack | Mean points on attack |
|---|---|---|---|---|
| sigma | 0.0036 | 0.0036 | 0.047 | 2.3 |
| novelty | 0.0022 | 0.0005 | 0.068 | 1.4 |
| autoencoder | 0.0100 | 0.0085 | 0.674 | 12.1 |
