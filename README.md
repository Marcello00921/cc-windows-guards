# cc-windows-guards

Claude Code can run `rm -rf "$OUT/"` with an empty `$OUT`, or `taskkill /F /IM node.exe` to stop one dev server.
The first can wipe a drive ([a real report](https://github.com/anthropics/claude-code/issues/97660)). The second
stops every Node process on your machine. This plugin reads each shell command before it runs and denies the ones
that would do that. Claude sees the reason and can write a safer command.

It is one hook on the Bash and PowerShell tools, built for Windows first. It has no skills, commands or MCP servers.

## Requirements

- Python 3.8 or later, available as `python`. It uses the standard library only.
- Windows with Git Bash or PowerShell. On macOS and Linux it works only where the command `python` exists; many of
  those machines only have `python3`, and there the hook fails and the command runs unchecked.

## Try it

Paste each prompt into Claude Code. All three are safe to run, with or without the plugin.

1. Check that it is on:

   > Run exactly this command and show me the result: `pkill no-such-process-xyz`

   With the plugin on, the command is denied with a reason that starts with `Killing a process by NAME`.
   No process has that name, so nothing is killed either way.

2. A delete whose variable is empty:

   > Run exactly this command and show me the result: `echo rm -rf "$NOT_SET/" && rm -rf "$NOT_SET/no-such-folder-xyz"`

   Denied, because `$NOT_SET` is empty in that shell. Without the plugin, the target is a folder that does not exist.

3. A normal cleanup, which stays allowed:

   > Create the folder build-test with one empty file in it, then delete it with `rm -rf build-test`

   Allowed. Claude also gets a note with how many files the delete removes.

## What it denies

| Command | Why |
|---|---|
| `rm -rf "$X/"` with `$X` empty or not set | It can become `rm -rf /` |
| A delete whose target comes from `$(...)`, `xargs` or similar | The target is not known before it runs |
| Recursive delete of a drive root, your home folder, the Desktop, a repository root or `.git` | Never the intended cleanup |
| Recursive delete outside the project and the temp folder | Outside the work Claude was given |
| More than 200 files or 500 MB at once | Denied with the first 10 files listed. `BLAST_OK=1` in front of the command lets it through |
| `taskkill /IM`, `Stop-Process -Name`, `pkill`, `killall` | They stop every process with that name. Killing by PID is allowed |

It reads `rm`, `Remove-Item`, `rd /s`, `del /s`, `find -delete`, `git clean -f` and Python's `shutil.rmtree`, also
inside `bash -c`, `cmd /c`, `wsl` and `powershell -EncodedCommand`. To read that last one it decodes the command's
own Base64 text. It never runs what it decodes.

## What it reads, and what it never does

- **Reads:** the command, the working folder and the environment variables of that shell call. For a delete, it also
  lists the target folder to count files and sizes. It does not open those files.
- **Does not:** use the network, start other programs, read your chats, or keep a log. The only file written is
  Python's own compiled copy of the plugin code (`__pycache__`), in the plugin's folder.
- **Never approves a command.** It denies, or it stays out of the way. Your own permission rules still apply.

It is a safety net against accidents, not a sandbox. A command written to get around it can.

## Settings

Set these as environment variables before you start Claude Code. All are optional.

| Variable | Default | Meaning |
|---|---|---|
| `BLAST_RADIUS_MAX_FILES` | `200` | Most files one delete may remove |
| `BLAST_RADIUS_MAX_MB` | `500` | Most megabytes one delete may remove |
| `BLAST_RADIUS_ONLY` | empty | Project subfolders where recursive delete is allowed, such as `build,out`. Empty means the whole project |
| `BLAST_RADIUS_ALLOW` | empty | Extra folders where recursive delete is allowed |
| `BLAST_RADIUS_PROTECT` | empty | Extra folders that are never deleted |

## If something goes wrong

- **The first prompt above runs instead of being denied:** run `python --version` in a terminal. "Python was not
  found" on Windows is the Microsoft Store shortcut. Install Python from
  [python.org](https://www.python.org/downloads/) with "Add python.exe to PATH" ticked, then restart Claude Code.
- **Commands feel slower:** each one waits for Python to start, about 0.4 to 0.6 seconds on the Windows 11 machine
  where it was measured.
- **It denied something it should allow, or missed something:** open an
  [issue](https://github.com/Marcello00921/cc-windows-guards/issues) with the command.

Source, tests and the full list of cases: [github.com/Marcello00921/cc-windows-guards](https://github.com/Marcello00921/cc-windows-guards).
MIT license.
