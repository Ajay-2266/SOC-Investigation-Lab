# Case 01: System and Account Discovery (T1082, T1087.001)

**MITRE ATT&CK:** Discovery, T1082 System Information Discovery, T1087.001 Account Discovery: Local Account
**NIST SP 800-61 phase:** Detection and Analysis
**Verdict:** Detection works for the test commands. Hits from other sources were benign admin activity (my own lab setup). Low severity, needs context to judge.

## Situation
I ran this case on a Windows 11 VM (WIN11-VICTIM) as a standard user (`labuser`). Sysmon was installed and its logs were forwarded to Splunk (index `sysmon`).

## Task
Detect built-in Windows commands that reveal information about the machine and its accounts. Attackers run these right after getting access to learn where they are and who else is on the system.

## Action
1. Ran `systeminfo`, `hostname` and `whoami` from `cmd.exe` on 2026-11-24.
2. Found all three in Splunk as Sysmon EventCode 1 (process creation).
3. Wrote a Sigma rule matching these program names, converted it to a Splunk search and ran it against all data.
4. On 2026-11-27, ran `net user` and `net localgroup administrators` from `cmd.exe`. Each command appears as two EventCode 1 events (`net.exe`, then `net1.exe`).
5. Wrote a Splunk rule for the `net` commands and tuned it (see Result).

Files: [attack](2-attack.md), [Sigma rule](1-detection-sigma.yml), [Splunk search](1-detection-splunk.spl), [tuning notes](3-tuning-notes.md)

## Result
**System discovery:** The rule caught all 3 test commands (parent `cmd.exe`, user `labuser`). It also returned 4 older `whoami` runs from `powershell.exe` as `labuser`, from my own checks during lab setup. The rule only looks at program names, so it cannot tell me from an attacker.

**Account discovery:** The first `net` rule (`net.exe` only, CommandLine containing `user`) had two problems:
- It missed a direct `net1.exe user` run.
- It matched `net localgroup "Remote Desktop Users"`, which is not what I wanted.

The tuned search covers both `net.exe` and `net1.exe`, matches only `user` and `localgroup administrators`, and excludes `net1.exe` events whose parent is `net.exe`. It returned exactly the 3 intended events. Before/after: [fill in].

**Open issue:** Some `net` events show `ParentImage` as `-`. They share a ParentProcessId with the same `cmd.exe` window that parented other commands correctly. I could not determine the cause. The Splunk forwarder also spawns `cmd.exe` constantly in the background, which adds noise to any `cmd.exe`-based rule.

## Lessons
- One discovery command alone is normal admin activity. Several in a short window from the same parent are more suspicious.
- Matching only program names gives false positives, so context (parent, user, arguments) is needed.
- Every `net` command creates two events, so a rule has to avoid double counting.
- These rules are low-severity hunting rules, not alerts to escalate.
- Next improvement: alert on 3 or more discovery commands within a few minutes from the same host.
