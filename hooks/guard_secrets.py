#!/usr/bin/env python3
"""PreToolUse hook: stop tools from reading secret files (.env, private keys, credential
files) or dumping the environment, so their contents never reach the model, the API,
or the session transcript on disk.

It is a guardrail, not a sandbox: a determined command (cp then cat, a script file that
prints a key, ...) can still get through. Disable with SESSION_TOOLS_ALLOW_SECRET_READS=1.
"""
import fnmatch, json, os, re, shlex, subprocess, sys, time

SAFE_SUFFIXES = ('.example', '.sample', '.template', '.dist', '.defaults', '.tpl', '.schema')
SENSITIVE_NAME = re.compile(
    r'^(?:\.env(?:\..+)?|.+\.env|\.envrc|id_(?:rsa|dsa|ecdsa|ed25519)|\.netrc|_netrc|\.pgpass|\.npmrc|\.pypirc|'
    r'\.git-credentials|\.?credentials(?:\.json)?|application_default_credentials\.json|secrets?\.(?:ya?ml|json|toml|env)|service[-_]account.*\.json|'
    r'.+\.(?:pem|key|p12|pfx|jks|keystore|ppk))$')
SENSITIVE_PATH = re.compile(r'(?:^|/)(?:\.aws/credentials|\.docker/config\.json|\.kube/config|\.config/gh/hosts\.yml)$')

READERS = {'cat', 'tac', 'less', 'more', 'most', 'head', 'tail', 'bat', 'batcat', 'grep', 'egrep', 'fgrep', 'rg',
           'ag', 'awk', 'gawk', 'sed', 'strings', 'xxd', 'od', 'hexdump', 'base64', 'cut', 'sort', 'uniq', 'nl',
           'diff', 'jq', 'yq', 'view', 'vim', 'vi', 'nano', 'emacs', 'column', 'tee', 'paste', 'fold', 'openssl',
           'dotenv', 'type', 'Get-Content', 'gc'}
ENV_DUMPERS = {'printenv', 'env', 'export', 'set', 'declare'}
# Commands that print secrets with no secret file on the command line: (program, regex on the rest)
SECRET_CLIS = [
    ('printenv', r'\S'), ('railway', r'^\s*(?:variables|vars|variable)\b'), ('heroku', r'^\s*config\b'),
    ('gh', r'^\s*auth\s+(?:token|status\s+.*-t|status\s+.*--show-token)'), ('kubectl', r'\bsecrets?\b'),
    # inspect dumps Config.Env unless --format picks something else; compose config interpolates .env values
    # unless it only lists names (--services, --volumes...)
    ('docker', r'^\s*(?:inspect|container\s+inspect)\b', lambda r: re.search(r'(?:--format|-f)[\s=]', r) and
     not re.search(r'Env|Config|\{\{\s*json\s+\.\s*\}\}', r)),
    ('docker', r'^\s*compose\b.*\bconfig\b', lambda r: re.search(COMPOSE_NAMES_ONLY, r)),
    ('docker-compose', r'\bconfig\b', lambda r: re.search(COMPOSE_NAMES_ONLY, r)),
    ('aws', r'^\s*(?:configure\s+(?:get|export-credentials)|sts\s+get-session-token|secretsmanager\s+get-secret-value|ssm\s+get-parameters?\b.*--with-decryption)'),
    ('gcloud', r'\bprint-(?:access|identity)-token\b|\bsecrets\s+versions\s+access\b'),
    ('stripe', r'^\s*config\b'), ('vercel', r'^\s*env\s+(?:pull|ls)\b'), ('netlify', r'^\s*env:(?:list|get)\b'),
    ('doppler', r'^\s*secrets\b'), ('op', r'^\s*(?:read|item\s+get)\b'), ('vault', r'^\s*(?:kv\s+get|read)\b'),
    ('pass', r'^\s*(?:show\s+)?\S'), ('security', r'find-(?:generic|internet)-password\b.*-[wg]'),
    ('wrangler', r'\bsecret\b'), ('npm', r'^\s*token\s+list\b'),
    # only auth settings: `npm config get prefix` is a path, and `npm config list` already prints "(protected)"
    ('npm', r'(?i)^\s*(?:config|c)\s+get\s+\S*(?:auth|token|password|_pass|certfile|keyfile)'),
    ('git', r'^\s*(?:config\b.*credential|credential\s+fill)'), ('supabase', r'\bstatus\b|\bsecrets\s+list\b'),
]
COMPOSE_NAMES_ONLY = r'--(?:services|volumes|profiles|images|networks|hash)\b|(?:^|\s)(?:-q|--quiet)\b'
SECRET_VAR = re.compile(r'\$\{?[A-Za-z_]*(?:KEY|TOKEN|SECRET|PASSW(?:OR)?D|PASSPHRASE|CREDENTIAL|DSN)[A-Za-z_]*\}?', re.I)
SHELLS = {'sh', 'bash', 'zsh', 'dash', 'ksh', 'fish'}
# Inline code: python -c, node -e, perl -e, php -r, ... or a heredoc fed to an interpreter.
INLINE_CODE = re.compile(r'(?:^|[\s;&|(`/])(?:python[\d.]*|pypy3?|node|nodejs|deno|bun|ruby|perl|php|Rscript|osascript)\b'
                         r'[^\n;&|]*?(?:\s(?:-[a-zA-Z]*[ceErp]|--eval|--print|eval|-)(?=\s|$|[\'"])|<<)')
WORD = re.compile(r'[^\\\s\'"`(),;=<>|&{}\[\]+:]+')
ENV_DUMP_CODE = re.compile(r'(?:print|pprint|dict|json\.dumps|repr|str)\(\s*os\.environ\s*\)|os\.environ\.items\(\)|'
                           r'(?:console\.(?:log|dir)|JSON\.stringify)\(\s*process\.env\s*[,)]|\bENV\.to_h\b|'
                           r'%ENV\b|getenv\(\s*\)|Deno\.env\.toObject')
SKIP_DIRS = {'.git', 'node_modules', '.venv', 'venv', '__pycache__', '.mypy_cache', '.pytest_cache', '.tox',
             'dist', 'build', 'target', '.next', '.cache', '.gradle', '.idea'}
WALK_BUDGET_S, WALK_MAX_ENTRIES = 1.5, 50000


def is_sensitive(path):
    if not path:
        return False
    p = path.strip().strip('"\'')
    p = re.sub(r'^.*[<>]', '', p)  # redirections like <.env
    base = os.path.basename(p.rstrip('/'))
    if base.lower().endswith(SAFE_SUFFIXES) or base.endswith('.pub'):
        return False
    return bool(SENSITIVE_NAME.match(base) or SENSITIVE_PATH.search(p))


def find_sensitive(root, budget=None):
    """Sensitive files under root (a dir or a file). Stops quietly when the budget runs out."""
    if os.path.isfile(root):
        return [root] if is_sensitive(root) else []
    found, seen, deadline = [], 0, time.monotonic() + (budget or WALK_BUDGET_S)
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        seen += len(files) + len(dirs)
        found += [os.path.join(dirpath, f) for f in files if is_sensitive(f)]
        if seen > WALK_MAX_ENTRIES or time.monotonic() > deadline:
            break
    return found


def expand_braces(pat):
    m = re.search(r'\{([^{}]*)\}', pat)
    if not m:
        return [pat]
    return [x for alt in m.group(1).split(',') for x in expand_braces(pat[:m.start()] + alt + pat[m.end():])]


def glob_match(path, glob):
    base = os.path.basename(path)
    return any(fnmatch.fnmatch(base, g) or fnmatch.fnmatch(path, g) or fnmatch.fnmatch(path, '*/' + g.lstrip('*/'))
               for g in expand_braces(glob))


def git_ignored(paths, cwd):
    if not paths:
        return set()
    try:
        r = subprocess.run(['git', 'check-ignore', '--stdin'], input='\n'.join(paths), capture_output=True,
                           text=True, cwd=cwd, timeout=2)
        return set(r.stdout.splitlines())
    except Exception:
        return set()


def leak_report(found, cwd):
    names = ', '.join(sorted({os.path.relpath(f, cwd) if cwd else f for f in found})[:5])
    return names + (' …' if len(found) > 5 else '')


def check_recursive_search(prog, args, cwd):
    """grep -r / rg / ag over a folder that holds secret files, printing matching lines."""
    opts, pos, i, explicit_pattern = [], [], 0, False
    includes, excludes, exclude_dirs, files_only, typed = [], [], [], False, False
    while i < len(args):
        t = args[i]
        if t == '--':
            pos += args[i + 1:]
            break
        if t.startswith('--'):
            name, _, val = t.partition('=')
            takes = name in ('--include', '--exclude', '--exclude-dir', '--glob', '--iglob', '--type', '--regexp',
                             '--file', '--max-count', '--context', '--after-context', '--before-context', '--type-add')
            if takes and not _:
                i += 1
                val = args[i] if i < len(args) else ''
            if name == '--include': includes.append(val)
            elif name == '--exclude': excludes.append(val)
            elif name == '--exclude-dir': exclude_dirs.append(val)
            elif name in ('--glob', '--iglob'):
                (excludes if val.startswith('!') else includes).append(val.lstrip('!'))
            elif name == '--type': typed = True
            elif name in ('--regexp', '--file'): explicit_pattern = True
            elif name in ('--files-with-matches', '--files-without-match', '--count', '--quiet', '--files',
                          '--count-matches', '--files-with-matches'): files_only = True
            opts.append(name)
        elif t.startswith('-') and len(t) > 1:
            flags = t[1:]
            for j, c in enumerate(flags):
                opts.append('-' + c)
                if c in 'lLcq':
                    files_only = True
                if c in 'egfmABCtTM' and prog != 'grep' or c in 'efmABCD' and prog == 'grep':
                    val = flags[j + 1:] or (args[i + 1] if i + 1 < len(args) else '')
                    if not flags[j + 1:]:
                        i += 1
                    if c in 'ef': explicit_pattern = True
                    elif c == 'g': (excludes if val.startswith('!') else includes).append(val.lstrip('!'))
                    elif c in 'tT' and prog != 'grep': typed = c == 't' or typed
                    break
        else:
            pos.append(t)
        i += 1
    if files_only or typed:
        return None
    if prog == 'grep':
        if not any(o in ('-r', '-R', '--recursive', '--dereference-recursive') for o in opts):
            return None
        hidden, use_gitignore = True, False
    else:  # rg / ag: recursive by default, skip hidden and git-ignored files unless told not to
        u = opts.count('-u')
        hidden = u >= 2 or any(o in ('--hidden', '-.', '--unrestricted') for o in opts)
        use_gitignore = u == 0 and not any(o in ('--no-ignore', '--no-ignore-vcs', '--unrestricted', '--skip-vcs-ignores')
                                           for o in opts)
    targets = pos if explicit_pattern else pos[1:]
    targets = [os.path.join(cwd, os.path.expanduser(t)) if not os.path.isabs(os.path.expanduser(t)) else os.path.expanduser(t)
               for t in (targets or ['.'])]
    found = []
    for t in targets:
        if os.path.isdir(t):
            found += [f for f in find_sensitive(t)
                      if (hidden or not any(part.startswith('.') for part in os.path.relpath(f, t).split(os.sep)))
                      and not any(glob_match(f, g) for g in excludes)
                      and not any(d in f.split(os.sep)[:-1] for d in exclude_dirs)
                      and (not includes or any(glob_match(f, g) for g in includes))]
    if use_gitignore and found:
        ign = git_ignored(found, cwd)
        found = [f for f in found if f not in ign]
    if not found:
        return None
    hint = "--exclude='.env*'" if prog == 'grep' else "-g '!.env*'"
    return (f'`{prog}` would search {leak_report(found, cwd)} and print the secret lines it matches. '
            f'Exclude them (e.g. `{hint}`), narrow the path, or list files only with `-l`.')


HEREDOC = re.compile(r'<<-?\s*([\'"]?)([A-Za-z_][A-Za-z0-9_]*)\1[^\n]*\n(.*?)(?:^\s*\2\s*$|\Z)', re.S | re.M)


def literal_text_out(cmd):
    """Blank text the shell never runs as commands: heredoc bodies (inline code in them is checked
    separately) and backticks inside single quotes, so `env` in a commit message is not a command."""
    cmd = HEREDOC.sub(lambda m: m.group(0)[:m.start(3) - m.start(0)] + '\n', cmd)
    out, q = [], None
    for c in cmd:
        if q is None and c in '\'"':
            q = c
        elif c == q:
            q = None
        out.append(' ' if c == '`' and q == "'" else c)
    return ''.join(out)


INTERPRETER = re.compile(r'^(?:python[\d.]*|pypy3?|node|nodejs|deno|bun|ruby|perl|php|Rscript|osascript)$')
CODE_FLAG = re.compile(r'^(?:-[a-zA-Z]*[ceErp]|--eval|--print|eval)$')


FILE_ACCESS = re.compile(r'(?:\bopen|\bPath|read_text|read_bytes|readFileSync|readFile|createReadStream|load_dotenv|'
                         r'dotenv_values|config|expanduser|File\.(?:read|open|readlines)|IO\.read|fopen|'
                         r'file_get_contents|parse_ini_file|slurp|readTextFile|Bun\.file|loadtxt|read_csv)\b[^)]*$')


PRINT_CALL = re.compile(r'(?:\bprint|\bpprint|\bputs|\bpp|\bp|\bsay|\becho|console\.(?:log|dir|error|info)|'
                        r'(?:sys|process)\.stdout\.write|\bwrite|json\.dumps|JSON\.stringify)\s*\(|'
                        r'\b(?:print|puts|say|echo)\s+')


def no_content_grep(args):
    shorts = ''.join(a[1:] for a in args if a.startswith('-') and not a.startswith('--'))
    longs = {a.split('=')[0] for a in args if a.startswith('--')}
    if set(shorts) & set('lLcq') or longs & {'--files-with-matches', '--files-without-match', '--count', '--quiet', '--silent'}:
        return True
    pats = [a for a in args if not a.startswith('-')]
    return 'o' in shorts and bool(pats) and re.fullmatch(r"\^\[[A-Za-z0-9_-]+\][+*]", pats[0]) is not None


def inline_code(cmd):
    """Only the code an interpreter runs: the argument of python -c / node -e / ..., and heredoc
    bodies fed to an interpreter. Not the rest of the command, so `. app.env; curl ... | python3 -c
    'import json'` is not mistaken for Python reading app.env."""
    if not INLINE_CODE.search(cmd):
        return []
    out = []
    for m in HEREDOC.finditer(cmd):
        line = cmd[cmd.rfind('\n', 0, m.start()) + 1:m.start()]
        if any(INTERPRETER.match(os.path.basename(t)) for t in re.split(r'[\s;&|()]+', line)):
            out.append(m.group(3))
    try:
        lx = shlex.shlex(literal_text_out(cmd), posix=True, punctuation_chars=True)
        lx.whitespace_split = True
        toks = list(lx)
    except ValueError:
        return out + [cmd]  # unparseable: fall back to the whole command
    for i, t in enumerate(toks):
        if not INTERPRETER.match(os.path.basename(t)):
            continue
        for j in range(i + 1, len(toks) - 1):
            if toks[j] and set(toks[j]) <= set(';&|()<>'):
                break
            if CODE_FLAG.match(toks[j]):  # node -p / --print prints the expression's value
                out.append(('print(' if toks[j] in ('-p', '--print') else '') + toks[j + 1])
                break
    return out


def split_commands(cmd):
    """Split on | || && ; & and newlines outside quotes. Returns (segments, substitutions): the bodies
    of $(...) and `...`, which the shell runs even inside double quotes, are returned separately and
    blanked in place, so `grep -E "(a|env)"` stays one command but `echo "$(env)"` is still seen."""
    segs, subs, cur, q, i, n = [], [], [], None, 0, len(cmd)
    while i < n:
        c = cmd[i]
        if q == "'":
            q = None if c == "'" else q
            cur.append(c); i += 1; continue
        if c == '\\' and i + 1 < n:
            cur.append(cmd[i:i + 2]); i += 2; continue
        if c == '$' and cmd[i + 1:i + 2] == '(' and cmd[i + 2:i + 3] != '(':
            depth, j = 1, i + 2
            while j < n and depth:
                depth += {'(': 1, ')': -1}.get(cmd[j], 0)
                j += 1
            if not re.search(r'[A-Za-z_][A-Za-z0-9_]*="?$', ''.join(cur)):  # VAR=$(...) captures, prints nothing
                subs.append(cmd[i + 2:j - 1])
            cur.append(' '); i = j; continue
        if c == '`':
            j = cmd.find('`', i + 1)
            j = n if j < 0 else j
            if not re.search(r'[A-Za-z_][A-Za-z0-9_]*="?$', ''.join(cur)):
                subs.append(cmd[i + 1:j])
            cur.append(' '); i = j + 1; continue
        if q == '"':
            q = None if c == '"' else q
            cur.append(c); i += 1; continue
        if c in '\'"':
            q = c; cur.append(c); i += 1; continue
        if c == '&' and (cmd[i - 1:i] in ('>', '<') or cmd[i + 1:i + 2] == '>'):
            cur.append(c); i += 1; continue  # 2>&1, &>file: redirections, not separators
        if c in '|;&\n':
            segs.append(''.join(cur)); cur = []
            i += 2 if cmd[i:i + 2] in ('||', '&&') else 1
            continue
        cur.append(c); i += 1
    segs.append(''.join(cur))
    return [s for s in segs if s.strip()], subs


def check_bash(cmd, cwd=None, depth=0):
    cwd = cwd or os.getcwd()
    for code in inline_code(cmd):
        for m in WORD.finditer(code):
            # Only a direct dump: print(open('.env').read()). Mentioning the file (docs being edited)
            # or loading it into a variable to use the key without showing it is fine.
            stmt = re.split(r'[;\n]', code[max(0, m.start() - 160):m.start()])[-1]
            if is_sensitive(m.group(0)) and FILE_ACCESS.search(stmt) and PRINT_CALL.search(stmt):
                return f'Inline code would read `{m.group(0)}`, which likely holds secrets.'
        if ENV_DUMP_CODE.search(code):
            return 'Inline code would print every environment variable, including secrets.'
    cmd = literal_text_out(cmd)
    segments, subs = split_commands(cmd)
    for sub in subs:  # $(...) and `...` run even inside double quotes
        if depth < 3:
            r = check_bash(sub, cwd, depth + 1)
            if r:
                return r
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
        prog = os.path.basename(toks[0].strip('()"\'`'))
        args = toks[1:]
        if prog in ENV_DUMPERS:
            flags_only = all(t.startswith('-') for t in args)
            if (prog in ('printenv', 'env') and flags_only) or (prog in ('export', 'declare') and args in (['-p'], ['-x'], ['-px'])) \
                    or (prog == 'set' and not args):
                return f'`{prog}` would print every environment variable, including secrets.'
        rest = seg.split(toks[0], 1)[-1] if toks[0] in seg else ' '.join(args)
        for cli, rx, *unless in SECRET_CLIS:
            if prog == cli and re.search(rx, rest) and not (unless and unless[0](rest)):
                return f'`{prog} {" ".join(args)[:40]}` prints secrets.'
        if prog in ('echo', 'printf') and SECRET_VAR.search(seg):
            return f'`{prog}` would print a secret variable.'
        if prog in READERS and any(re.match(r'^/proc/[^/]+/environ$', a) for a in args):
            return f'`{prog}` would print a process environment.'
        if prog in SHELLS and '-c' in args and depth < 3:
            inner = args[args.index('-c') + 1] if args.index('-c') + 1 < len(args) else ''
            r = check_bash(inner, cwd, depth + 1)
            if r:
                return r
        if prog == 'eval' and depth < 3:
            r = check_bash(' '.join(args), cwd, depth + 1)
            if r:
                return r
        if prog in ('grep', 'egrep', 'fgrep', 'rg', 'ag'):
            r = check_recursive_search('grep' if prog.endswith('grep') else prog, args, cwd)
            if r:
                return r
        if prog == 'cut' and any(t in ('-f1', '-f', '1') for t in args) and any(t in ('-d=', "-d'='") or t == '=' for t in args):
            continue  # cut -d= -f1 FILE: lists key names only
        if prog in ('grep', 'egrep', 'fgrep', 'rg') and no_content_grep(args):
            continue  # -l / -c / -q, or -o '^[A-Z_]+': file names, counts or key names only
        if prog in READERS or (prog in ('python', 'python3', 'node', 'ruby', 'perl') and ('-c' in args or '-e' in args)):
            files = args
            if prog in ('grep', 'egrep', 'fgrep', 'rg', 'ag', 'sed', 'awk', 'gawk') and not any(
                    a in ('-e', '-f', '--regexp', '--file', '--expression') or
                    a.startswith(('--regexp=', '--file=', '--expression=')) for a in args):
                pos = [a for a in args if not a.startswith('-')]
                files = [a for a in args if a not in pos[:1]]  # the first positional is the pattern / script
            for t in files:
                if is_sensitive(t):
                    return f'`{prog}` would print the contents of `{t}`, which likely holds secrets.'
        if re.search(r'<\s*\S+', seg):
            for m in re.finditer(r'<\s*(\S+)', seg):
                if is_sensitive(m.group(1)):
                    return f'Redirecting `{m.group(1)}` into a command would expose its contents.'
    return None


def check_grep_tool(ti, cwd):
    if ti.get('output_mode') != 'content' or ti.get('type'):
        return None
    root = os.path.join(cwd, os.path.expanduser(ti.get('path') or '.'))
    glob = ti.get('glob')
    found = [f for f in find_sensitive(root) if not glob or glob_match(f, glob)]
    if found:
        return (f'Searching for content here would also read {leak_report(found, cwd)} and return the secret '
                'lines it matches. Narrow `path`, set `glob` or `type` to the files you need, or use '
                'output_mode "files_with_matches".')
    return None


def main():
    if os.environ.get('SESSION_TOOLS_ALLOW_SECRET_READS') == '1':
        return 0
    if os.environ.get('SESSION_TOOLS_MASK_OUTPUT', '1') != '0':
        return 0  # 0.4+: nothing is denied; the PostToolUse hook masks the output instead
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
        cwd = data.get('cwd') or os.getcwd()
        if is_sensitive(ti.get('path')) or is_sensitive(ti.get('glob')):
            reason = f'Searching `{ti.get("path") or ti.get("glob")}` would expose secret values.'
        else:
            reason = check_grep_tool(ti, cwd)
    elif tool == 'Bash':
        reason = check_bash(ti.get('command', ''), data.get('cwd'))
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
