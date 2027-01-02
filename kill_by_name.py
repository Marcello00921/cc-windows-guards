# -*- coding: utf-8 -*-
"""kill_by_name: deny killing processes by NAME. Kill only the PID of what you started.

Why: `taskkill /F /IM python.exe` run by one agent to clean up its own test processes kills EVERY
python on the machine: other agents' long runs, MCP servers, dev servers, background jobs of other
sessions. A sandbox that isolates files does not isolate processes, and "work only inside this folder"
does not reach a command that kills by image name.

Denies: `taskkill` with `/IM`; `Stop-Process -Name` (any prefix: `-n`, `-ProcessName`, alias `spps`);
`Get-Process` without `-Id` piped into `Stop-Process` or `.Kill()` (also through `Where-Object` filters);
`pkill`; `killall` (also inside quotes: `bash -lc "pkill -f x"`); `kill $(pgrep|pidof ...)`;
`wmic process where name=... delete|call terminate`; `Win32_Process` filtered by name and terminated (CIM/WMI);
`kill -Name x` (the PowerShell alias). From the PowerShell tool only, `kill -n x` too: in bash `-n` is a signal.
Allows: `taskkill /PID <n> /T /F`, `kill <pid>`, `Stop-Process -Id <n>`.
Any internal error lets the command through (a guard that breaks work by its own bug is worse than none).

    python kill_by_name.py < event.json        (PreToolUse hook, JSON on stdin)
"""
import json
import re
import sys

for _f in (sys.stdout, sys.stderr):
    try:
        _f.reconfigure(encoding="utf-8")
    except Exception:
        pass

# PowerShell accepts any unambiguous prefix of a parameter: `-n`, `-na`, `-Name`, `-ProcessName`, `-pr`
_PS_NAME = r"-(?:n(?:a(?:me?)?)?|pr(?:o(?:c(?:e(?:s(?:s(?:n(?:a(?:me?)?)?)?)?)?)?)?)?)(?=[\s:]|$)"
# a command start: line start, separator, or a quote (`bash -lc "pkill ..."` from the PowerShell tool)
_START = r"(?:^|[\s;&|(\"'])"

PATTERNS = (
    ("taskkill /IM", re.compile(r"\btaskkill(?:\.exe)?\b[^\n;&|]*?\s[/-]{1,2}im\b", re.I)),
    ("Stop-Process -Name", re.compile(r"\b(?:Stop-Process|spps)\b[^\n;|]*\s" + _PS_NAME, re.I)),
    ("Get-Process <name> | Stop-Process", re.compile(
        r"\b(?:Get-Process|gps|ps)\s+(?!-Id\b)(?!-)[^\n|;]*\|\s*(?:Stop-Process|spps|kill)\b", re.I)),
    ("pkill", re.compile(_START + r"pkill\b", re.I)),
    ("killall", re.compile(_START + r"killall\b", re.I)),
    # PIDs looked up by name, then killed. `pgrep -P <pid>` (children of a PID) is allowed.
    ("kill $(pgrep)", re.compile(r"\bkill\b[^\n;]*\$\(\s*(?:pgrep(?![^\n;|)]*\s-P\b)|pidof)\b", re.I)),
    ("kill $(ps | grep)", re.compile(r"\bkill\b[^\n;]*\$\(\s*ps\b[^\n;)]*\|\s*e?grep\b", re.I)),
    ("name lookup | xargs kill", re.compile(
        r"(?:\bpgrep\b(?![^\n;&|]*\s-P\b)|\bpidof\b|\bps\b[^\n;&]*\|\s*e?grep\b|"
        r"\btasklist\b[^\n;&]*\|\s*(?:e?grep|findstr)\b)[^\n;&]*\|\s*xargs\b[^\n;|&]*\b(?:kill|taskkill)\b", re.I)),
    ("for in $(pgrep) kill", re.compile(
        r"\bfor\s+\w+\s+in\s+\$\(\s*(?:pgrep(?![^\n;|)]*\s-P\b)|pidof)\b[^\n)]*\)\s*;?\s*do\b[^\n]*?\bkill\b", re.I)),
    ("taskkill /FI IMAGENAME", re.compile(
        r"\btaskkill(?:\.exe)?\b(?![^\n;&|]*\s[/-]{1,2}pid\b)[^\n;&|]*?\s[/-]{1,2}fi\s+[\"']?imagename\b", re.I)),
    ("Stop-Process (Get-Process <name>)", re.compile(
        r"\b(?:Stop-Process|spps)\b[^\n;|]*\(\s*(?:Get-Process|gps)\s+(?!-Id\b)", re.I)),
    ("foreach (Get-Process <name>) Stop-Process", re.compile(
        r"\bforeach\s*\(\s*\$\w+\s+in\s+(?:Get-Process|gps)\s+(?!-Id\b)[^\n]*?\b(?:Stop-Process|spps|kill)\b", re.I)),
    ("Get-Process <name> | ForEach-Object { Stop-Process }", re.compile(
        r"\b(?:Get-Process|gps)\s+(?:-Name\s+)?(?![-|])[^\n|;]+\|\s*(?:ForEach-Object|foreach|%)\s*"
        r"\{[^\n}]*\b(?:Stop-Process|spps|kill)\b", re.I)),
    ("Win32_Process by name | Stop-Process", re.compile(
        r"\bWin32_Process\b[^\n;]*\bname\b[^\n;]*\|[^\n;]*\bStop-Process\b", re.I)),
    ("wmic by name", re.compile(r"\bwmic\b[^\n]*\bprocess\b[^\n]*\bname\b[^\n]*\b(?:delete|terminate)\b", re.I)),
    ("Win32_Process by name | Terminate", re.compile(
        r"\bWin32_Process\b[^\n;]*\bname\b[^\n;]*\bTerminate\b", re.I)),
    # `kill -Name x` is Stop-Process in PowerShell; bash `kill` has no `-Name` / `-ProcessName`
    ("kill -Name (PowerShell alias)", re.compile(_START + r"kill\s[^\n;|]*?-(?:Process)?Name\b", re.I)),
)
# only from the PowerShell tool: there `kill` is Stop-Process and `-n` is -Name (in bash, `kill -n 9` is a signal)
PS_ONLY = (
    ("kill -n (PowerShell alias)", re.compile(_START + r"kill\s[^\n;|]*?" + _PS_NAME, re.I)),
)
# Get-Process without -Id whose objects reach Stop-Process or .Kill(), in the same statement:
# `Get-Process -Name node | Stop-Process`, `Get-Process | ? Name -eq x | Stop-Process`, `(Get-Process x).Kill()`
_GPS = re.compile(r"\b(?:Get-Process|gps)\b", re.I)
_GPS_KILL = re.compile(r"\|\s*(?:Stop-Process|spps|kill)\b|\.Kill\s*\(", re.I)
_BY_ID = re.compile(r"(?:^|\s)-Id\b|\.Id\s*-(?:eq|in)\b|\bId\s+-(?:eq|in)\b", re.I)


# A command that only searches, prints or records text can MENTION a kill without running one:
# `grep -rn pkill .`, `git commit -m "block killall"`. Those segments are dropped before matching.
_INERT = re.compile(r"^\s*(?:e?grep|rg|findstr|Select-String|sls|echo|printf|Write-Output|Write-Host|"
                    r"git\s+(?:commit|log|grep)|gh\s+(?:issue|pr))(?=\s|$)", re.I)
# A literal program lookup also only reads text. Do not hide options that could run a program,
# such as a command passed as man's pager.
_LOOKUP = re.compile(r"^\s*(?:(?:which|man|type|Get-Command|Get-Help)\s+|command\s+-v\s+)"
                     r"[\w.][\w.-]*\s*$", re.I)
# grep at the end of a pipeline can only filter the preceding command's output.
_TAIL_FILTER = re.compile(r"^\s*e?grep(?=\s|$)", re.I)
# ...unless that text reaches something that runs it
_RUNS = re.compile(r"^\s*(?:sudo\s+)?(?:\S*[/\\])?(?:bash|sh|zsh|cmd|powershell|pwsh|iex|Invoke-Expression|xargs|ssh)"
                   r"(?:\.exe)?(?=\s|$)", re.I)
# group 1 is skipped over (strings, escaped characters, comments), group 2 separates segments.
# The escape character is `\` in bash and a backtick in PowerShell.
_SEGMENT = re.compile(r"""("(?:\\.|[^"\\])*"|'[^']*'|\\.|(?<![^\s;&|])\#[^\n]*)|(\|\||&&|[;|&\n])""", re.S)
_PS_SEGMENT = re.compile(r"""("(?:`.|[^"`])*"|'[^']*'|`.|(?<![^\s;&|])\#[^\n]*)|(\|\||&&|[;|&\n])""", re.S)
# `git commit -m "$(cat <<'EOF' ... EOF)"`: a heredoc with a quoted delimiter is literal text
_LITERAL_HEREDOC = re.compile(r"\$\(cat <<-?\s*'(\w+)'\r?\n.*?\n\s*\1\s*\)", re.S)


# @'...'@ and @"..."@: opened at the end of a line, closed at the start of another
HERE_STRING = re.compile("|".join(r"@%s[ \t]*\r?\n(?:(.*?)\r?\n)??%s@" % (q, q) for q in (
    "['\u2018-\u201b]", "[\"\u201c-\u201e]")), re.S)
HIDE_QUOTES = {ord("'"): "\ue110", ord('"'): "\ue111"}       # put back after the text is split


def plain_powershell(text):
    """The text with the characters PowerShell reads alike written in ASCII: a curly quote is a quote, a long dash
    starts a parameter, any Unicode space separates words. Quoted text, comments and names stay as they are."""
    out, quote, i = [], "", 0
    while i < len(text):
        c = text[i]
        if c == "`" and quote != "'":
            out.append(text[i:i + 2])
            i += 2
            continue
        start = not out or out[-1][-1] in " \t\r\n;|&(){},"
        here = None if quote else HERE_STRING.match(text, i)
        if here:                                 # becomes an ordinary string: the quotes inside it do not count
            q = "'" if here.group()[1] in "'\u2018\u2019\u201a\u201b" else '"'
            body = here.group(1) or here.group(2) or ""
            out.append(q + body.translate(HIDE_QUOTES) + ("\n" if body.endswith("`") else "") + q)
            i = here.end()
            continue
        kind = '"' if c in '"\u201c\u201d\u201e' else "'" if c in "'\u2018\u2019\u201a\u201b" else ""
        if quote:
            if kind == quote:
                c, quote = kind, ""
        elif kind:
            c = quote = kind
        elif text.startswith("<#", i) or start and c == "#":
            end = text.find("\n" if c == "#" else "#>", i + 1)
            end = len(text) if end < 0 else end if c == "#" else end + 2
            out.append(text[i:end])
            i = end
            continue
        elif start and c in "\u2013\u2014\u2015":
            c = "-"
        elif c.isspace() and c not in "\t\r\n":
            c = " "
        out.append(c)
        i += 1
    return "".join(out)


def _executable_part(cmd: str, ps: bool = False) -> str:
    """The command without the segments that only mention text."""
    cmd = _LITERAL_HEREDOC.sub("TEXT", cmd)
    parts, seps, last = [], [], 0
    for m in (_PS_SEGMENT if ps else _SEGMENT).finditer(cmd):
        if m.group(2):
            parts.append(cmd[last:m.start()])
            seps.append(m.group(2))
            last = m.end()
    parts.append(cmd[last:])
    seps.append("")
    out, i = [], 0
    while i < len(parts):
        j = i
        while seps[j] == "|" and j + 1 < len(parts):  # the whole pipeline
            j += 1
        runs = any(_RUNS.match(p) for p in parts[i:j + 1])
        head = not runs
        for k in range(i, j + 1):
            p, s = parts[k], seps[k]
            literal = not re.search(r"\$\(|`|[<>]\(", p)
            head = head and bool(_INERT.match(p)) and literal
            # A last-stage grep or lookup cannot feed another command; keep all earlier ones.
            tail = k == j and not runs and literal and bool(_TAIL_FILTER.match(p) or _LOOKUP.fullmatch(p))
            out.append((" " if head or tail else p) + s)
        i = j + 1
    return "".join(out)


def match(event: dict) -> str:
    """Name of the kill-by-name pattern found in the command, or ''."""
    cmd = str(((event or {}).get("tool_input") or {}).get("command") or "")
    ps = str((event or {}).get("tool_name") or "").lower().startswith("power")
    if re.search(r"\b(?:powershell|pwsh)\b", cmd, re.I):    # the inner command may be quoted: read it all alike
        cmd = re.sub(r"[^\S\r\n]", " ", re.sub("[\u2013-\u2015]", "-", cmd))
    cmd = _executable_part(plain_powershell(cmd) if ps else cmd, ps)
    cmd = cmd.translate({ord(v): chr(k) for k, v in HIDE_QUOTES.items()})
    for name, rx in PATTERNS + (PS_ONLY if ps else ()):
        if rx.search(cmd):
            return name
    for stmt in re.split(r"[;\n]", cmd):
        if _GPS.search(stmt) and _GPS_KILL.search(stmt) and not _BY_ID.search(stmt):
            return "Get-Process ... | Stop-Process / .Kill()"
    return ""


def decide(event: dict):
    """PreToolUse response for one hook event, or None."""
    which = match(event)
    if not which:
        return None
    text = ("Killing a process by NAME (%s) takes down every matching process on the machine, not only yours: "
            "other sessions, background jobs, MCP and dev servers. Kill the PID of what YOU started: "
            "`taskkill /PID <pid> /T /F`, `kill <pid>`, `Stop-Process -Id <pid>`." % which)
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                   "permissionDecisionReason": text}}


def read_event():
    """The hook event. Claude Code sends UTF-8, whatever encoding Python picks for stdin on this machine. A byte
    that is not UTF-8 becomes a replacement character: the command is still judged."""
    return json.loads(sys.stdin.buffer.read().decode("utf-8-sig", "replace") or "{}")


def main() -> int:
    try:
        event = read_event()
    except Exception:
        return 0
    r = decide(event)
    if r:
        print(json.dumps(r))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        sys.exit(0)
