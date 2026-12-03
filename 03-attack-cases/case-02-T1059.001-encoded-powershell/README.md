# Case 02: Detecting Encoded PowerShell (T1059.001, T1027)

## Situation

My lab has a Windows 11 victim VM sending Sysmon logs to a Splunk server. Attackers commonly hide commands by Base64-encoding them and running them through `powershell.exe -EncodedCommand`, which makes the command unreadable in logs and easy to miss.

## Task

Simulate the technique safely, find it in the logs, and build a Splunk detection that catches it with as few false positives and misses as possible.

## Action

1. Built a Base64 (UTF-16LE) string for the harmless command `whoami` and ran it with `-EncodedCommand` from `cmd.exe`.
2. Found the launch in Splunk as Sysmon EventCode 1 and compared it with my predictions (process, parent, command line).
3. Wrote a first rule matching `-enc` in the command line, and made it case-insensitive after a case-sensitivity problem.
4. Tested more variants (`-enc`, `-Enc`, `-ENC`), then tried to break the rule with `-e`, `-ec` and a legitimate `-Encoding UTF8` command.
5. Found one false positive and two misses, and explained why each happened.
6. Rewrote the rule as a regex that requires the flag, a space, and a Base64-style string.
7. Re-tested and recorded before/after results.

## Result

| | First rule | Tuned rule |
|---|---|---|
| Encoded commands caught (of 6) | 4 | 6 |
| Missed | 2 | 0 |
| False positives | 1 | 0 |

The tuned rule still has known limits (other flag spellings such as `-en`, renamed or different binaries, encoded text not on the command line). They are listed in the tuning notes along with ideas for closing them.

## If this alert fires (L1 response)

1. **Read the alert:** note the host, user and time.
2. **Decode the string** to see what the command really does:
   `[System.Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('<string>'))`
3. **Check the parent process:** is it normal for this user and host (for example an admin tool), or unexpected (an Office app, a browser)?
4. **Check surrounding activity** on the same host around the same time: new processes, network connections, other commands from the same user.
5. **Decide:** true positive, false positive or unsure.
   - True positive: escalate to L2 and consider isolating the host.
   - False positive: close with a note on why, and consider tuning or allow-listing.

## Files

| File | Contents |
|---|---|
| `1-detection-splunk.spl` | Final tuned Splunk search |
| `2-attack.md` | Attack steps, predictions and evidence |
| `3-tuning-notes.md` | First rule, problems found, fix, before/after, limits |
| `screenshots/` | Evidence for each stage |

## References

- MITRE ATT&CK: [T1059.001](https://attack.mitre.org/techniques/T1059/001/), [T1027](https://attack.mitre.org/techniques/T1027/)
- NIST SP 800-61 (incident handling): detection and analysis phase
