# Changelog

Before 0.4.0: see the commit history.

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
