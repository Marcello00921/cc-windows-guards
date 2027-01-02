# Changelog

Before 0.4.0: see the commit history.

## 0.4.3

Fixed. **Up to 0.4.2, `cd /other/folder && rm -rf "$PWD/x"` in Bash was allowed.** Every system was affected. Please update.

What went wrong: the guard took `$PWD` from its own environment, which holds the folder where the command starts, not the
one it is in after the `cd`. `$(pwd)` and plain relative paths were already judged in the right folder. `$PWD` now follows
every `cd`, and `$OLDPWD` in a recursive delete is denied, because its value is not known.

## 0.4.2

Fixed. **Up to 0.4.1, a delete could run because the guard was still reading the disk.** In a project with a very large
folder, `rm -rf big/**/*.zzz; rm -rf ~` was one of them. Every system was affected. Please update.

What went wrong: the guard had a time budget, but it only looked at the clock when a file matched. A wildcard or a `find`
that matches nothing opened every folder and never looked. Past 10 seconds Claude Code stops waiting for the hook and runs
the command. Measured on a large folder: no answer after 30 s before, a denial in about 5 s now.

What changes for you:

- The clock is checked in every folder, and one budget of 4 s (it was 2.5 s) covers the whole command.
- Running out of time now denies. Before, a count that stopped early let the command through with a note. If only the
  count did not fit, `BLAST_OK=1` in front of the command allows it. A wildcard that could not be read stays denied:
  write the exact folder.
- With `BLAST_RADIUS_MAX_FILES` above 20000, the count now goes up to your cap instead of stopping at 20000.

## 0.4.1

Fixed. **On Windows, 0.4.0 and every version before it let some deletes run because of one character in the command.**
`rm -rf "C:/Users/Ángel"` was one of them. If you use the blast radius guard on Windows, please update.

What went wrong: Claude Code sends the hook UTF-8, and Python on Windows reads it as cp1252 unless told otherwise. Some
characters do not survive that: `Á`, `Í`, a few Russian letters, some Chinese characters and emoji, and the closing curly
quote. The guard decided to deny, quoted the command in its answer, could not write the answer, and exited without a
word. For Claude Code, silence means "go ahead". It was enough to have the character in the path or in the first 160
characters of the command, even in an `echo` before the delete.

Other accented letters, such as `é`, were denied outside the project as they should be. Inside the project they were read
as a folder that does not exist, so the file cap did not apply: a folder `décor` with 250 files went through a cap of 200.

How it was found: on 31 December we fed the hook folder names such as José, Ángel and Íris. We had only tested plain
English names until then. We do not know of anyone who lost files to this. Linux and macOS with a UTF-8 locale were not
affected.

The same check, and a review of the fix, turned up three more gaps, on every system. All are closed:

- PowerShell reads a long dash as `-`, a curly quote as a quote and a non-breaking space as a space. The guards did not, so
  `Remove-Item –Recurse C:\other`, pasted from a document, was allowed. So was `Stop-Process –Name node`.
- A delete inside `powershell "..."`, `powershell -e <base64>`, `powershell -com "..."` or `powershell /c "..."` was not
  read. Only `-Command`, `-c`, `-EncodedCommand` and `-enc` were.
- An apostrophe inside a PowerShell here-string (`@'` ... `'@`) hid the commands after it.

Still not covered: the guard does not open the files a command runs, such as `clean.sh` or `powershell -File clean.ps1`.

## 0.4.0

Fixed. Earlier versions let some recursive deletes through because the guard did not read the command line the way
the shell does. If you use the blast radius guard, please update. It now reads:

- lines continued on the next line, and comments that contain an apostrophe
- quoted or escaped punctuation as part of a word, so `find` with groups or `-exec` is judged to its end
- `${VAR%/}`, `${VAR:0:3}` and similar forms, with the value they give; an empty variable is denied as before
- `cmd` switches written together
- the commands inside a PowerShell script block, such as `try { }` and `ForEach-Object { }`
- `$x = Join-Path ...` in PowerShell, with the path it gives

Changed:

- `find` with `-o`, groups or tests the guard cannot check now counts only the files that can match. Before, it counted
  every file, so a narrow delete could be denied for its size.
- A target that cannot be worked out from the command is denied in these forms too, as it already was for `$(...)`.
  Write the path as a literal instead.
