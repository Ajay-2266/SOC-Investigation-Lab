# Case 02: Tuning Notes

## First rule

```
index=sysmon EventCode=1 Image="*powershell.exe"
| where like(lower(CommandLine), "%-enc%")
```

Idea: PowerShell launches whose command line contains `-enc`. This covers `-enc` and `-EncodedCommand`, and `lower()` makes it ignore capital letters.

Side note from building it: the first attempt used a plain wildcard (`CommandLine="*-enc*"`) and returned 0 events, while `*-Enc*` matched my test event. In this search form the wildcard match appeared to be case sensitive, so I switched to `lower()`. A rule that depends on exact capitals is weak, because PowerShell accepts `-ENC`, `-Enc` and `-eNc` equally.

![First rule result](screenshots/04-first-rule-result.png)

Testing variants (`-enc`, `-Enc`, `-ENC`) showed the case-insensitive version catches all of them:

![Variants detected](screenshots/05-variants-detected.png)

## What went wrong

I then tried to break the rule with three more commands.

**False positive:** `powershell.exe -Command "Get-Content C:\Windows\win.ini -Encoding UTF8"` matched. This is a normal command, but `-Encoding` contains the text `-enc`.

**Misses:** `powershell.exe -e <string>` and `powershell.exe -ec <string>` were not caught. PowerShell accepts shortened forms of `-EncodedCommand`, and the rule only looked for `-enc`. An attacker only has to type the shortest form to avoid it.

Lesson: matching a piece of text can match things that were never meant, and can miss shorter forms of the same behaviour. What separates the attack from the false positive is the shape of the command: the real flag is followed by a space and then a long Base64 string.

![Before tuning](screenshots/06-before-tuning.png)

## The fix

```
index=sysmon EventCode=1 Image="*powershell.exe"
| regex CommandLine="(?i)\s-e(c|nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{8,}"
```

| Part | What it does |
|---|---|
| `(?i)` | Ignore capital letters |
| `\s-e` | A space, then `-e`, so the flag must start a word |
| `(c\|nc\|ncodedcommand)?` | Optional ending, so `-e`, `-ec`, `-enc` and `-encodedcommand` all match |
| `\s+` | Requires a space after the flag. This is what excludes `-Encoding` (letters follow directly) |
| `[A-Za-z0-9+/=]{8,}` | Requires at least 8 Base64-style characters after the flag |

![After tuning](screenshots/07-after-tuning.png)

## Before and after

Same 24-hour window, 6 encoded commands run plus 1 harmless control command:

| | First rule | Tuned rule |
|---|---|---|
| Encoded commands caught (of 6) | 4 | 6 |
| Missed | 2 (`-e`, `-ec`) | 0 |
| False positives | 1 (`-Encoding UTF8`) | 0 |

## Limits

This rule still has gaps. These are the ones I know about:

- **Other flag spellings.** PowerShell also accepts forms such as `-en` and `-enco`. The regex only allows `-e`, `-ec`, `-enc` and `-encodedcommand`.
- **Other programs or renamed binaries.** The rule only checks `Image="*powershell.exe"`. It would miss `pwsh.exe` (PowerShell 7) and a copy of PowerShell renamed to something else. A fix would be to also check the `OriginalFileName` field in Sysmon, which keeps the original name of the file.
- **Encoded text not on the command line.** If an attacker builds the command in pieces inside a script, or uses another way to run it, the Base64 string never appears as one block in `CommandLine`. This needs PowerShell script block logging (Event ID 4104) as a second data source.
- **Legitimate encoded commands.** Some management and deployment software uses `-EncodedCommand` too. Before escalating an alert, an analyst should check the user, the parent process and whether the decoded command makes sense for that host. A real deployment would need an allow-list for known software.
