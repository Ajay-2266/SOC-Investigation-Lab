# Case 02: Encoded PowerShell Command

**MITRE ATT&CK:** T1059.001 (Command and Scripting Interpreter: PowerShell), T1027 (Obfuscated Files or Information)
**Date run:** 2026-12-01

## What this attack is

Attackers often hide the command they want to run by Base64-encoding it and passing it to PowerShell with the `-EncodedCommand` flag. A human skimming logs sees random-looking text instead of the real command, and simple keyword searches for the plain command miss it. PowerShell still decodes and runs it. This lab uses a harmless command (`whoami`) so the behaviour can be studied safely.

## Scenario

| Role | Who / what |
|---|---|
| Attacker | Me, simulating someone already running commands as `labuser` on the victim |
| Defender | Me, as a SOC L1 analyst working in Splunk |
| Victim | Win11-Victim (Windows 11 VM, Sysmon + Splunk Universal Forwarder) |
| SIEM | Splunk-Server (receives Sysmon logs in index `sysmon`) |

## Commands run on Win11-Victim

The encoded string for `whoami` was built in PowerShell as Base64 of UTF-16LE text: `dwBoAG8AYQBtAGkA`.

| Command | Result |
|---|---|
| `powershell.exe -EncodedCommand dwBoAG8AYQBtAGkA` | Printed `win11-victim\labuser` |
| `powershell.exe -enc dwBoAG8AYQBtAGkA` | Same output |
| `powershell.exe -Enc dwBoAG8AYQBtAGkA` | Same output |
| `powershell.exe -ENC dwBoAG8AYQBtAGkA` | Same output |
| `powershell.exe -e dwBoAG8AYQBtAGkA` | Same output |
| `powershell.exe -ec dwBoAG8AYQBtAGkA` | Same output |
| `powershell.exe -Command "Get-Content C:\Windows\win.ini -Encoding UTF8"` | Harmless control command, not an encoded command |

All six encoded variants run as the same attack. The last command is a legitimate command used to test for false positives.

## Predictions versus what Splunk showed

| Question | My prediction | Actual |
|---|---|---|
| Which process runs the command? | "c2c" (confused with C2 infrastructure) | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| What is the parent process? | Command prompt or PowerShell | `C:\Windows\System32\cmd.exe` (correct) |
| What looks suspicious? | The path, the behaviour and the hash | The `-EncodedCommand` flag followed by a long Base64 string in `CommandLine` |

Lesson: for this attack the clue is in the command line, not the file path or hash, because the program itself (`powershell.exe`) is a normal Windows binary.

Note: Sysmon logged two spaces between `powershell.exe` and the flag, so detection patterns should not depend on exact spacing.

## Evidence

Encoding the command:

![Encoded command built](screenshots/01-encode-command.png)

Running the encoded command from cmd.exe:

![Attack run](screenshots/02-attack-run.png)

The same launch logged by Sysmon (EventCode 1) in Splunk, showing `Image`, `ParentImage` and `CommandLine`:

![Raw Sysmon event in Splunk](screenshots/03-splunk-raw-event.png)
