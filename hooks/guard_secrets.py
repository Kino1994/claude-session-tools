#!/usr/bin/env python3
"""PreToolUse hook: stop tools from reading secret files (.env, private keys, credential
files) or dumping the environment, so their contents never reach the model, the API,
or the session transcript on disk.

It is a guardrail, not a sandbox: a determined command (python -c, cp then cat, ...) can
still get through. Disable with SESSION_TOOLS_ALLOW_SECRET_READS=1.
"""
import json, os, re, shlex, sys

SAFE_SUFFIXES = ('.example', '.sample', '.template', '.dist', '.defaults', '.tpl', '.schema')
SENSITIVE_NAME = re.compile(
    r'^(?:\.env(?:\..+)?|.+\.env|\.envrc|id_(?:rsa|dsa|ecdsa|ed25519)|\.netrc|_netrc|\.pgpass|\.npmrc|\.pypirc|'
    r'\.git-credentials|credentials(?:\.json)?|secrets?\.(?:ya?ml|json|toml|env)|service[-_]account.*\.json|'
    r'.+\.(?:pem|key|p12|pfx|jks|keystore|ppk))$')
SENSITIVE_PATH = re.compile(r'(?:^|/)(?:\.aws/credentials|\.docker/config\.json|\.kube/config|\.config/gh/hosts\.yml)$')

READERS = {'cat', 'tac', 'less', 'more', 'most', 'head', 'tail', 'bat', 'batcat', 'grep', 'egrep', 'fgrep', 'rg',
           'ag', 'awk', 'gawk', 'sed', 'strings', 'xxd', 'od', 'hexdump', 'base64', 'cut', 'sort', 'uniq', 'nl',
           'diff', 'jq', 'yq', 'view', 'vim', 'vi', 'nano', 'emacs', 'column', 'tee', 'paste', 'fold', 'openssl',
           'dotenv', 'type', 'Get-Content', 'gc'}
ENV_DUMPERS = {'printenv', 'env', 'export', 'set', 'declare'}


def is_sensitive(path):
    if not path:
        return False
    p = path.strip().strip('"\'')
    p = re.sub(r'^.*[<>]', '', p)  # redirections like <.env
    base = os.path.basename(p.rstrip('/'))
    if base.lower().endswith(SAFE_SUFFIXES) or base.endswith('.pub'):
        return False
    return bool(SENSITIVE_NAME.match(base) or SENSITIVE_PATH.search(p))


def check_bash(cmd):
    segments = re.split(r'\|\||&&|[|;&\n]|\$\(|`', cmd)
    for seg in segments:
        try:
            toks = shlex.split(seg, posix=True)
        except ValueError:
            toks = seg.split()
        # drop leading VAR=value assignments and wrappers
        while toks and (re.match(r'^[A-Za-z_][A-Za-z0-9_]*=', toks[0]) or toks[0] in ('sudo', 'command', 'exec', 'nohup', 'time')):
            toks = toks[1:]
        if not toks:
            continue
        prog = os.path.basename(toks[0])
        args = toks[1:]
        if prog in ENV_DUMPERS:
            flags_only = all(t.startswith('-') for t in args)
            if (prog in ('printenv', 'env') and flags_only) or (prog in ('export', 'declare') and args in (['-p'], ['-x'], ['-px'])) \
                    or (prog == 'set' and not args):
                return f'`{prog}` would print every environment variable, including secrets.'
        if prog == 'cut' and any(t in ('-f1', '-f', '1') for t in args) and any(t in ('-d=', "-d'='") or t == '=' for t in args):
            continue  # cut -d= -f1 FILE: lists key names only
        if prog in READERS or (prog in ('python', 'python3', 'node', 'ruby', 'perl') and ('-c' in args or '-e' in args)):
            for t in args:
                if is_sensitive(t):
                    return f'`{prog}` would print the contents of `{t}`, which likely holds secrets.'
        if re.search(r'<\s*\S+', seg):
            for m in re.finditer(r'<\s*(\S+)', seg):
                if is_sensitive(m.group(1)):
                    return f'Redirecting `{m.group(1)}` into a command would expose its contents.'
    return None


def main():
    if os.environ.get('SESSION_TOOLS_ALLOW_SECRET_READS') == '1':
        return 0
    try:
        data = json.load(sys.stdin)
    except Exception:
        return 0
    tool = data.get('tool_name', '')
    ti = data.get('tool_input') or {}
    reason = None
    if tool in ('Read', 'NotebookRead'):
        p = ti.get('file_path') or ti.get('notebook_path')
        if is_sensitive(p):
            reason = f'`{p}` likely holds secrets.'
    elif tool == 'Grep':
        if is_sensitive(ti.get('path')) or is_sensitive(ti.get('glob')):
            reason = f'Searching `{ti.get("path") or ti.get("glob")}` would expose secret values.'
    elif tool == 'Bash':
        reason = check_bash(ti.get('command', ''))
    if not reason:
        return 0
    msg = (reason + ' Its contents would be sent to the model and stored in the session transcript '
           '(~/.claude/projects). Blocked by session-tools. To see which keys exist without values, use e.g. '
           "`cut -d= -f1 FILE`. If the user really wants this, they can run it themselves with `! <command>` "
           'or set SESSION_TOOLS_ALLOW_SECRET_READS=1.')
    print(json.dumps({'hookSpecificOutput': {'hookEventName': 'PreToolUse',
                                             'permissionDecision': 'deny',
                                             'permissionDecisionReason': msg}}))
    return 0


if __name__ == '__main__':
    sys.exit(main())
