#!/usr/bin/env python3
"""SessionStart hook: warn when a file loaded into every session (memory notes, CLAUDE.md) holds a
secret. Those files are re-sent to the model in each session, so one pasted password leaks again and
again. Memory notes (Claude's own files) are masked in place; CLAUDE.md files (yours, maybe in git)
are only reported. Never prints a value. Off with SESSION_TOOLS_CONTEXT_CHECK=0.
"""
import glob, json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), 'skills', 'redact-transcripts'))
import redact  # noqa: E402


def context_files(cwd):
    home = os.path.expanduser('~')
    enc = re.sub(r'[^A-Za-z0-9]', '-', os.path.realpath(cwd))
    memory = glob.glob(os.path.join(home, '.claude', 'projects', enc, 'memory', '**', '*.md'), recursive=True)
    instr = [os.path.join(home, '.claude', 'CLAUDE.md')]
    d = os.path.realpath(cwd)
    while True:  # CLAUDE.md files are loaded from cwd up to /
        instr += [os.path.join(d, n) for n in ('CLAUDE.md', 'CLAUDE.local.md', os.path.join('.claude', 'CLAUDE.md'))]
        if d in ('/', home) or os.path.dirname(d) == d:
            break
        d = os.path.dirname(d)
    return [f for f in memory if os.path.isfile(f)], [f for f in instr if os.path.isfile(f)]


def main():
    if os.environ.get('SESSION_TOOLS_CONTEXT_CHECK', '1') == '0':
        return 0
    try:
        data = json.load(sys.stdin)
    except Exception:
        data = {}
    cwd = data.get('cwd') or os.getcwd()
    memory, instr = context_files(cwd)
    home = os.path.expanduser('~')
    masked, flagged = [], []
    for f in memory:
        c = redact.redact_text_file(f, full=True)
        if c:
            masked.append(f'{f.replace(home, "~")} ({", ".join(sorted(c))})')
    for f in instr:
        try:
            found = redact.find_secrets(open(f, errors='ignore').read())
        except OSError:
            continue
        if found:
            flagged.append(f'{f.replace(home, "~")} ({", ".join(sorted({k for k, _ in found}))})')
    if not (masked or flagged):
        return 0
    lines = []
    if masked:
        lines.append('session-tools masked secrets in memory notes loaded into every session: ' + '; '.join(masked) +
                     '. Rotate them: they were already sent to the model in earlier sessions.')
    if flagged:
        lines.append('session-tools: these instruction files, loaded into every session, appear to contain secrets: ' +
                     '; '.join(flagged) + '. Move the values to an env file and rotate them.')
    msg = ' '.join(lines)
    print(json.dumps({'systemMessage': msg,
                      'hookSpecificOutput': {'hookEventName': 'SessionStart',
                                             'additionalContext': msg + ' Tell the user once; never print the values.'}}))
    return 0


if __name__ == '__main__':
    sys.exit(main())
