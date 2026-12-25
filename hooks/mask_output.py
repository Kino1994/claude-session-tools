#!/usr/bin/env python3
"""PostToolUse hook: mask secrets in a tool's output before Claude sees it. The masked version is
also what Claude Code writes to the transcript, so the value never reaches the model or the disk.

Two levels:
  * always: anything shaped like a secret (API keys, tokens, Bearer headers, user:pass@ URLs,
    private keys), plus the exact values of secrets this machine holds (.env / *.env / *.key files
    in the project and ~/.config, secret-named environment variables), wherever they show up;
  * when the call touched a secret source (cat .env, env, printenv, railway variables, a grep
    over .env files, Read of a key file...): every KEY=value is masked too, except harmless values
    (true, 3000, production, plain URLs), so Claude still sees which keys exist.

Off with SESSION_TOOLS_MASK_OUTPUT=0 (the guard then denies those calls instead, as before 0.4).
"""
import glob, json, os, re, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import guard_secrets as guard  # noqa: E402
import mask  # noqa: E402

CACHE = os.path.expanduser('~/.cache/session-tools/known-values.json')
KNOWN_GLOBS = ['~/.config/**/*.env', '~/.config/**/.env*', '~/.config/**/*.key', '~/.env*']


FILES_CACHE = os.path.expanduser('~/.cache/session-tools/secret-files.json')
RESCAN_S = 600
PROJECT_DEPTH = 3  # folder levels below cwd / git root scanned: ./.env, ./a/.env, ./a/b/.env


def global_secret_files():
    """~/.config can be huge: walk it at most every RESCAN_S seconds, keep the list in between."""
    try:
        c = json.load(open(FILES_CACHE))
        if time.time() - c['at'] < RESCAN_S:
            return set(c['files'])
    except Exception:
        pass
    files = set()
    for g in KNOWN_GLOBS:
        files.update(glob.glob(os.path.expanduser(g), recursive=True))
    try:
        os.makedirs(os.path.dirname(FILES_CACHE), mode=0o700, exist_ok=True)
        try:
            prev = json.load(open(FILES_CACHE)).get('projects', {})
        except Exception:
            prev = {}
        with open(FILES_CACHE + '.tmp', 'w') as fh:
            json.dump({'at': time.time(), 'files': sorted(files), 'projects': prev}, fh)
        os.replace(FILES_CACHE + '.tmp', FILES_CACHE)
    except OSError:
        pass
    return files


def project_secret_files(cwd):
    """Secret files in cwd and its git root (two levels), cached per folder like the global list."""
    key = os.path.realpath(cwd)
    try:
        c = json.load(open(FILES_CACHE))
        hit = c.get('projects', {}).get(key)
        if hit and time.time() - hit['at'] < RESCAN_S:
            return set(hit['files'])
    except Exception:
        c = {}
    root = cwd
    try:
        import subprocess
        r = subprocess.run(['git', 'rev-parse', '--show-toplevel'], cwd=cwd, capture_output=True, text=True, timeout=2)
        root = r.stdout.strip() or cwd
    except Exception:
        pass
    files = set()
    for base in {cwd, root}:
        base = os.path.realpath(base)
        top = base.count(os.sep)
        for dp, dirs, fs in os.walk(base):  # three levels (monorepos: apps/web/.env), heavy folders skipped
            if dp.count(os.sep) - top >= PROJECT_DEPTH:
                dirs[:] = []
            else:
                dirs[:] = [d for d in dirs if d not in guard.SKIP_DIRS]
            files.update(os.path.join(dp, f) for f in fs if guard.is_sensitive(f))
    try:
        c = json.load(open(FILES_CACHE)) if os.path.exists(FILES_CACHE) else {}
        c.setdefault('projects', {})[key] = {'at': time.time(), 'files': sorted(files)}
        with open(FILES_CACHE + '.tmp', 'w') as fh:
            json.dump(c, fh)
        os.replace(FILES_CACHE + '.tmp', FILES_CACHE)
    except Exception:
        pass
    return files


def secret_files(cwd):
    files = global_secret_files() | project_secret_files(cwd)
    return sorted(f for f in files if os.path.isfile(f) and os.path.getsize(f) < 1_000_000)


def known_values(cwd):
    """Exact secret values to hide; cached by the files' mtimes so each call stays cheap."""
    files = secret_files(cwd)
    stamp = [[f, os.path.getmtime(f)] for f in files]
    env_vals = sorted(v for k, v in os.environ.items() if mask.SECRET_NAME.search(k) and len(v) >= 8)
    try:
        c = json.load(open(CACHE))
        if c.get('stamp') == stamp:
            return sorted(set(c['values']) | set(env_vals), key=len, reverse=True)
    except Exception:
        pass
    vals = set()
    for f in files:
        text = open(f, errors='ignore').read()
        if f.endswith('.key') or 'PRIVATE KEY' in text:
            vals.update(l.strip() for l in text.splitlines() if len(l.strip()) >= 16 and not l.startswith('-----'))
        for k, v in mask.parse_env_file(f).items():
            if len(v) >= 8 and not mask.harmless(k, v):
                vals.add(v)
    try:
        os.makedirs(os.path.dirname(CACHE), mode=0o700, exist_ok=True)
        fd = os.open(CACHE + '.tmp', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w') as fh:
            json.dump({'stamp': stamp, 'values': sorted(vals)}, fh)
        os.replace(CACHE + '.tmp', CACHE)
    except OSError:
        pass
    return sorted(vals | set(env_vals), key=len, reverse=True)


def touched_secrets(tool, ti, cwd):
    """Did this call read a secret source? Then every KEY=value in its output gets masked."""
    if tool in ('Read', 'NotebookRead'):
        return guard.is_sensitive(ti.get('file_path') or ti.get('notebook_path'))
    if tool == 'Grep':
        return bool(guard.is_sensitive(ti.get('path')) or guard.is_sensitive(ti.get('glob')) or
                    guard.check_grep_tool(ti, cwd))
    if tool == 'Bash':
        return bool(guard.check_bash(ti.get('command', ''), cwd))
    return False


def walk(o, m):
    if isinstance(o, str):
        if len(o) < 6:
            return o
        m.in_pem = False
        return ''.join(m.line(l) for l in o.splitlines(True))
    if isinstance(o, list):
        return [walk(x, m) for x in o]
    if isinstance(o, dict):
        return {k: (v if k in ('filePath', 'type', 'tool_use_id') else walk(v, m)) for k, v in o.items()}
    return o


def main():
    if os.environ.get('SESSION_TOOLS_MASK_OUTPUT', '1') == '0':
        return 0
    try:
        data = json.load(sys.stdin)
    except Exception:
        return 0
    resp = data.get('tool_response')
    if resp is None:
        return 0
    tool, ti, cwd = data.get('tool_name', ''), data.get('tool_input') or {}, data.get('cwd') or os.getcwd()
    m = mask.Masker(known_values(cwd), mask_assignments=touched_secrets(tool, ti, cwd))
    new = walk(resp, m)
    if new != resp:
        print(json.dumps({'hookSpecificOutput': {'hookEventName': 'PostToolUse', 'updatedToolOutput': new}}))
    return 0


if __name__ == '__main__':
    sys.exit(main())
