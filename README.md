# Detection Engineernig Lab: Attack, Detect, Investigate, Document

A home lab where I run real attack techniques on a Windows 11 VM, collect the logs in Splunk, write detection rules, tune them, and document each case the way a SOC L1 analyst would. Each case follows STAR (Situation, Task, Action, Result) and maps to MITRE ATT&CK and NIST SP 800-61.

## Goal
Build practical SOC L1 skills: log analysis, detection rules, alert triage, and clear documentation. I run every attack myself, so I know exactly what the logs should show.

## Lab Architecture
| Machine | Role | Software |
|---|---|---|
| WIN11-VICTIM | Attack target | Windows 11 Enterprise (eval), Sysmon (SwiftOnSecurity config), Splunk Universal Forwarder |
| Splunk-Server | Log collection and search | Ubuntu Server 24.04 LTS, Splunk Enterprise |

Both VMs run in VirtualBox on a Windows 11 host (16 GB RAM). Logs go to two Splunk indexes: `sysmon` (Sysmon) and `wineventlog` (Security, System, PowerShell, Defender).

## Project Flow
1. **Lab setup:** build the VMs and connect them. → `01-lab-setup/`
2. **Log collection:** forward Sysmon and Windows logs to Splunk and verify they arrive. → `02-log-collection/`
3. **Attack cases:** per attack, run it, find it in Splunk, write and tune a rule. → `03-attack-cases/`
4. **Alert response:** what an analyst does when each alert fires. → `04-alert-response/`
5. **Results:** summary table and tuning numbers across all cases. → `05-results/`

## Attack Cases
| Case | Technique | Status |
|---|---|---|
| 01 | Discovery: T1082, T1087.001 (`systeminfo`, `whoami`, `net user`) | Done, tuned |
| 02 | Encoded PowerShell: T1059.001, T1027 | Attack and tuning done, write-up in progress |
| 03 | Persistence: scheduled task plus registry Run key | Planned |
| 04 | Brute force: password guessing | Planned |
| 05 | Ransomware-style file activity (dummy files only) | Planned |

Every case folder uses the same layout: `README.md` (STAR), `1-detection-*`, `2-attack.md`, `3-tuning-notes.md`.

## Results So Far
- Case 01: the first `net user` rule missed a direct `net1.exe` run and matched an unrelated `localgroup` command. The tuned rule returned exactly the 3 intended events.
- Case 02: the first encoded-PowerShell rule caught 4 of 6 test variants with 1 false positive. The tuned regex rule caught 6 of 6 with 0 false positives.

## Known Limits
- Each rule is tested only against my own lab activity and a small baseline, so real-world false-positive rates are unknown.
- Some Sysmon events show a missing `ParentImage`; the cause is not yet found (details in case 01).

## Skills Demonstrated
Splunk SPL searching, Sysmon log analysis, Sigma rule writing, detection tuning with before/after measurement, MITRE ATT&CK mapping, incident documentation.

## References
MITRE ATT&CK, NIST SP 800-61, SwiftOnSecurity Sysmon config, Sigma rules.
