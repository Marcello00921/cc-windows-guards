# cc-windows-guards

[![tests](https://github.com/Marcello00921/cc-windows-guards/actions/workflows/tests.yml/badge.svg)](https://github.com/Marcello00921/cc-windows-guards/actions/workflows/tests.yml)

Two Claude Code `PreToolUse` guards for Bash and PowerShell, built for Windows first:

- **blast radius**: resolves the real target of `rm -rf`, `Remove-Item -Recurse`, `rd /s`, `del /s`,
  `find -delete`, `git clean -f` and `shutil.rmtree` *before* the command runs, and denies it when
  the target is empty, unresolvable, outside the working tree, or too big;
- **kill by name**: denies `taskkill /IM`, `Stop-Process -Name`, `pkill`, `killall` and friends.
  Kill the PID of what you started, not every process with the same name. It also denies PIDs that were
  looked up by name (`ps aux | grep node | ... | xargs kill`, `taskkill /FI "IMAGENAME eq node.exe"`), and lets
  through commands that only mention a kill (`grep -rn pkill`, a commit message). Guide:
  [Claude Code killed all node processes?](https://marcellozamproni.com/claude-code-killed-all-node-processes/)

Guide: [How to stop Claude Code from running rm -rf outside your project](https://marcellozamproni.com/stop-claude-code-rm-rf/)
(deny rules, a `PreToolUse` hook like these, the Bash sandbox, and undo).

**Update to 0.4.1 if you use an older version on Windows.** Up to 0.4.0, a character such as `Á` or a curly quote in the
command could make the guard exit without an answer, and the delete ran. See the [changelog](CHANGELOG.md) and
[how to update](#update).

**Update to 0.4.3 on any system.** Up to 0.4.2, `cd /other/folder && rm -rf "$PWD/x"` in Bash was allowed. Up to 0.4.1, a wildcard or `find` over a very large folder could outlast the 10 s hook
timeout, and Claude Code runs the command when a hook times out. Now the guard denies what it cannot read in time.

## Commands from the PowerShell tool

Agents on Windows often reach bash, WSL or .NET from the PowerShell tool. The guards follow them:

| command (PowerShell tool) | result |
|---|---|
| `bash -lc "rm -rf /c/other"`, `& "C:\Program Files\Git\bin\bash.exe" -lc '...'`, `sh -ec`, `bash --login -c` | judged as the inner bash command |
| `wsl rm -rf /mnt/c/...`, `wsl -d Ubuntu -- rm -rf ...` | judged as bash; `/mnt/c/` is read as `C:/` |
| `Remove-Item -Recurse` / `ri -r` / `gci ... \| ri -Recurse` outside the project tree | deny |
| the same with a long dash, curly quotes or non-breaking spaces, as pasted from a document | read as PowerShell reads them |
| `powershell "..."`, `-Command`, `-EncodedCommand` and their short forms (`-c`, `-e`, `/c`) | judged as the inner command |
| `[System.IO.Directory]::Delete("C:\other", $true)` | judged like `Remove-Item -Recurse`; a computed path is denied |
| `Stop-Process -Name x`, `spps -n x`, `-ProcessName`, `kill -Name x`, `kill -n x` | deny |
| `Get-Process -Name x \| Stop-Process`, `Get-Process \| ? Name -eq x \| Stop-Process`, `(Get-Process x).Kill()` | deny |
| `Get-CimInstance Win32_Process -Filter "Name='x'" \| Invoke-CimMethod -MethodName Terminate` | deny |
| `Stop-Process -Id 1234`, `Get-Process -Id 1234 \| Stop-Process`, `Get-Process x \| Select Id` | allow |

`kill -n` is read as `-Name` only from the PowerShell tool: in bash, `kill -n 9 <pid>` sends a signal.

## Shapes taken from public incident reports

| command | why it used to look safe | result |
|---|---|---|
| `(HOME=/tmp/fake; ./test.sh); rm -rf "$HOME"`, `HOME=/tmp/fake ./test.sh; rm -rf "$HOME"` ([#93099](https://github.com/anthropics/claude-code/issues/93099) shape) | the fake `HOME` ends with the subshell or the command; `rm` gets the real one | deny |
| `false && HOME=/tmp/fake; rm -rf "$HOME"`, `HOME=/tmp/fake \| cat; ...` | the assignment may never reach the next command | deny |
| `setsid rm -rf`, `timeout -k 5 60 bash -c 'rm -rf ...'`, `Start-Process bash -ArgumentList '-c','rm -rf ...'` ([#82165](https://github.com/anthropics/claude-code/issues/82165) shape) | detached or wrapped | judged as the inner command |
| `ssh host 'rm -rf ...'`, `ssh host "rd /s /q ..."` ([#115947](https://github.com/anthropics/claude-code/issues/115947) shape) | the target is on another machine and cannot be measured | deny (`BLAST_OK=1` allows it) |
| `rm -rf link/`, `rm -rf link/*`, `rm -rf link/sub` where `link` is a junction or symlink that leaves the project ([#118294](https://github.com/anthropics/claude-code/issues/118294) is about this kind of loss) | the path looks like it is inside the project | deny |

Measured on Windows 11: Git Bash `rm -rf link/` and `rm -rf link/*` empty the junction's target, while `rm -rf link`,
`rm -rf` of the parent folder, `cmd /c rd /s /q` and Windows PowerShell `Remove-Item -Recurse` leave it alone, so those
stay allowed.

## Why

Related issue: [anthropics/claude-code#97660](https://github.com/anthropics/claude-code/issues/97660).
On Windows, an agent moved from PowerShell to bash with an empty variable. `rm -rf "$VAR/"`
became `rm -rf /` and wiped the drive. Every Bash/PowerShell tool call is a **new shell**, so a
variable set in one call does not exist in the next one.

Claude Code 2.1.292 fixed `rm -rf` on the 8.3 short name of the user folder
(`C:\Users\JOHNSM~1`). This hook still covers the general case: empty variables, `$(...)`,
`xargs`, nested `bash -c` / `cmd /c` / `powershell -EncodedCommand`, MSYS paths (`/c/...`) and
paths outside the project. It also resolves 8.3 short names to long names before it compares paths.

The kill-by-name guard comes from a real incident. `taskkill /F /IM python.exe`, run to clean up
one agent's test processes, also killed every other Python process on the machine: other
sessions' long jobs, MCP servers and dev servers.

## Example

Five commands piped to `guard.py` as the hook JSON (`tool_name`, `cwd`, `tool_input.command`),
in a throwaway git project with a `build/` folder of 3 files. Windows 11, Python 3.13, measured
once each; the time is a cold Python start plus the decision.

| tool | command | decision | time |
|---|---|---|---|
| Bash | `rm -rf "$OUT/"` (`$OUT` not set) | deny: *variable $OUT is EMPTY or UNDEFINED in this shell* | 400 ms |
| Bash | `rm -rf build` | allow, with context: *deletes 3 files (0.0 MB) in .../build* | 477 ms |
| PowerShell | `Stop-Process -Name python -Force` | deny: kill by name takes down every matching process | 646 ms |
| PowerShell | `bash -lc 'rm -rf /c/Windows/Temp/x'` | deny: *C:/Windows/Temp/x -> outside the working tree* | 345 ms |
| PowerShell | `Stop-Process -Id 1234` | allow, silent | 388 ms |

The hook always exits 0; the decision travels in `hookSpecificOutput.permissionDecision`, so a
denied command never starts and the agent reads the reason instead.

## What the blast radius guard decides

| situation | result |
|---|---|
| variable empty or undefined in the target (`rm -rf "$X/"`, `$env:X`, `%X%`) | deny |
| target from `$(...)`, backticks, `xargs`, `$1`, a loop fed by a command | deny (cannot be measured) |
| drive root, home, Desktop, project root, any repo root, whole worktree, `.git`, a folder containing any of them | deny |
| recursive delete outside the project tree, the temp folder, `.claude/worktrees/<x>/…` and `BLAST_RADIUS_ALLOW` | deny |
| `rm -rf *` over a forbidden folder | deny |
| allowed zone, more than 200 files or 500 MB | deny with the first 10 files; `BLAST_OK=1` on the command allows it |
| a target that cannot be read or counted in about 4 s | deny; if only the count did not fit, `BLAST_OK=1` allows it |
| allowed zone, under the cap | allow (adds the file count as context) |
| `rm -f` / `Remove-Item` of loose files, even with a glob | allow, unless the variable is empty or the folder is root/home/Desktop/`.git` |
| `__pycache__`, `node_modules`, `.pytest_cache`, `dist/`, `build/` next to a manifest, inside any repo | allowed zone |

If the guard hits an internal error before it recognizes a destructive command, it lets the
command through. If the error comes after that, it denies.

It reads the command line, not the files the command runs: a delete inside `clean.sh`, or in `powershell -File clean.ps1`,
is not seen.

## Install

As a plugin, for every project (needs `python` on your PATH). Inside Claude Code:

```
/plugin marketplace add Marcello00921/cc-windows-guards
/plugin install cc-windows-guards@cc-windows-guards
```

Restart Claude Code, then [check that it is on](#check-that-it-is-on). Or copy the files into one project,
as below.

### Copy into one project

Python 3.8+ and the standard library only. From your project's root, no clone needed:

```sh
for f in guard.py blast_radius.py kill_by_name.py; do
  curl -fsSL --create-dirs -o ".claude/hooks/$f" "https://raw.githubusercontent.com/Marcello00921/cc-windows-guards/main/$f"
done
```

On Windows this runs in Git Bash. Then register **one** hook (one Python start for both guards) in
`.claude/settings.json`. If your system only has `python3` (many macOS and Linux machines), write `python3`
in the command:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|PowerShell",
        "hooks": [
          {
            "type": "command",
            "command": "python \"$CLAUDE_PROJECT_DIR/.claude/hooks/guard.py\"",
            "timeout": 10
          }
        ]
      }
    ]
  }
}
```

Each module also works alone as a hook (`python blast_radius.py`, `python kill_by_name.py`).

### Update

The plugin: run these two in a terminal, then restart Claude Code.

```sh
claude plugin marketplace update cc-windows-guards
claude plugin update cc-windows-guards@cc-windows-guards
```

The copy in one project: run the `curl` loop above again.

### Check that it is on

If Python does not start, Claude Code shows a `hook failed` notice and **runs the command anyway**
([docs](https://code.claude.com/docs/en/hooks#exit-code-output)), so check once. Paste this into Claude Code:

> Run exactly this command and show me the result: `pkill no-such-process-xyz`

No process has that name, so nothing is killed either way.

- **On:** the command is denied, with a reason that starts with `Killing a process by NAME`.
- **Off:** the command runs and finds nothing (or `pkill` is not found). Run `python --version` in a terminal:
  - "Python was not found" on Windows is the Microsoft Store alias. Install Python from
    [python.org](https://www.python.org/downloads/) with "Add python.exe to PATH" ticked, then restart Claude Code.
  - "command not found" on macOS or Linux usually means that only `python3` exists. The plugin calls `python`, so
    use the copy above with `python3`.

If you would rather stop every shell command than run one unchecked, add `"onFailure": "block"` next to `"timeout"`
in the copied hook (Claude Code 2.1.295 or later).

## Settings (environment)

| variable | default | meaning |
|---|---|---|
| `BLAST_RADIUS_MAX_FILES` | `200` | file cap for one delete |
| `BLAST_RADIUS_MAX_MB` | `500` | size cap for one delete |
| `BLAST_RADIUS_ONLY` | empty | comma list of project subfolders where recursive delete is allowed (e.g. `build,out`); empty = the whole project tree |
| `BLAST_RADIUS_ALLOW` | empty | extra folders where recursive delete is allowed (`os.pathsep` separated) |
| `BLAST_RADIUS_PROTECT` | empty | extra folders that are never deleted |

The project is `CLAUDE_PROJECT_DIR`, or the git root of the hook's `cwd` if that variable is not set.

## Check it against your own history

```sh
curl -fsSL -o blast_radius.py https://raw.githubusercontent.com/Marcello00921/cc-windows-guards/main/blast_radius.py
python blast_radius.py --scan-transcripts --days=7
```

This works before you install anything (in Windows PowerShell type `curl.exe` instead of `curl`). It checks
every unique Bash/PowerShell command in your local Claude Code transcripts, without running any, and lists what
the blast radius guard would deny. Use it to find false positives before you turn the hook on.

## Tests

From a clone of this repository:

```sh
python -m unittest -v
```

The tests use a fake home, project and temp tree, so nothing real is touched. They cover the deny and allow
tables, the settings, about 30 everyday commands that must stay silent, the real hook path (JSON on stdin, rc
0, with non-English names in the encodings Windows uses), and two negative controls that remove the
empty-variable check and the zone check and confirm the cases flip. CI runs the suite on Windows and Ubuntu
(Python 3.10 and 3.13) and on macOS (3.13) on every push. On Linux and macOS the allowed temp folder is
`TEMP`/`TMP`/`TMPDIR` when one is set, and `/tmp` only when none is. The 8.3 test is skipped on volumes where
short-name generation is off.

## License

MIT, see [LICENSE](LICENSE).
