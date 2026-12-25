#!/usr/bin/env python3
"""Redact secrets in Claude Code session transcripts (~/.claude/projects/**/*.jsonl),
historical or live.

Usage:
  redact.py [FILE ...]      redact the given transcripts
  redact.py --all           redact every transcript under ~/.claude/projects, plus the other places
                            Claude Code keeps what a session saw: prompt history (history.jsonl),
                            large tool outputs (tool-results/), snapshots of edited files
                            (file-history/), memory notes, the paste cache and background jobs
  redact.py --all --transcripts-only   only the transcripts
  redact.py --dry-run ...   only report what would be redacted (never prints secrets)
  redact.py --full ...      rescan from the start, ignoring the saved offsets
  redact.py --rotation [ROOT ...]  which secrets ever masked are STILL in use (.env/key files under
                            ROOTs and ~/.config, and the environment), so you know what to rotate
  redact.py --hook          hook mode (PostToolUse / UserPromptSubmit / Stop / SessionEnd):
                            read the hook JSON on stdin and redact its transcript_path
                            in a detached worker

How it stays safe on a live transcript Claude Code is still appending to:
  * secrets are overwritten IN PLACE with a mask of the SAME byte length
    ("[REDACTED:kind]***" or "*****"), so the file keeps its inode, size and line offsets,
    and appends that land meanwhile are never lost (no temp file + rename);
  * only complete lines are touched, and each rewritten line must still parse as JSON;
  * the scanned offset per transcript is saved in ~/.cache/session-tools/redact/, so a live
    session costs only the new bytes; a replaced or shrunk file is rescanned from 0;
  * one worker per transcript (flock); it keeps going while the file grows.
No backup is kept: it would keep the secret. NOTE: the transcript format is internal.
"""
import argparse, collections, fcntl, glob, hashlib, json, os, re, subprocess, sys, time

STATE_DIR = os.path.expanduser('~/.cache/session-tools/redact')

# (kind, regex, group holding the secret: 0 = whole match)
PATTERNS = [
    ('private-key', re.compile(r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----'), 0),
    ('anthropic', re.compile(r'\bsk-ant-[A-Za-z0-9_\-]{20,}'), 0),
    ('openai', re.compile(r'\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{32,}'), 0),
    ('stripe', re.compile(r'\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}'), 0),
    ('stripe-webhook', re.compile(r'\bwhsec_[A-Za-z0-9]{20,}'), 0),
    ('github', re.compile(r'\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})'), 0),
    ('gitlab', re.compile(r'\bglpat-[A-Za-z0-9_\-]{20,}'), 0),
    ('aws-key-id', re.compile(r'\b(?:AKIA|ASIA)[0-9A-Z]{16}\b'), 0),
    ('google', re.compile(r'\bAIza[0-9A-Za-z_\-]{35}'), 0),
    ('slack', re.compile(r'\bxox[abposr]-[A-Za-z0-9-]{10,}'), 0),
    ('huggingface', re.compile(r'\bhf_[A-Za-z0-9]{30,}'), 0),
    ('npm', re.compile(r'\bnpm_[A-Za-z0-9]{36}\b'), 0),
    ('jwt', re.compile(r'\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}'), 0),
    ('resend', re.compile(r'\bre_[A-Za-z0-9]{8,}_[A-Za-z0-9]{16,}'), 0),
    ('google-oauth', re.compile(r'\bGOCSPX-[A-Za-z0-9_\-]{20,}'), 0),
    ('sendgrid', re.compile(r'\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{30,}'), 0),
    ('telegram', re.compile(r'\b\d{8,10}:AA[A-Za-z0-9_\-]{33}\b'), 0),
    ('digitalocean', re.compile(r'\bdo[por]_v1_[a-f0-9]{64}\b'), 0),
    ('supabase', re.compile(r'\bsbp_[a-f0-9]{40}\b'), 0),
    ('pypi', re.compile(r'\bpypi-AgE[A-Za-z0-9_\-]{50,}'), 0),
    ('url-password', re.compile(r'\b[a-zA-Z][a-zA-Z0-9+.\-]*://[^\s:/@"\']+:([^\s@/"\']{3,})@'), 1),
    # Authorization: Bearer xxx / -H "Authorization: token xxx" / a bare "Bearer xxx"
    ('bearer', re.compile(r'(?i)\b(?:authorization|x-api-key|api-key|x-auth-token)\s*:\s*(?:(?:bearer|token|basic)\s+)?'
                          r'([A-Za-z0-9._~+/\-]{12,}=*)'), 1),
    ('bearer', re.compile(r'\b[Bb]earer\s+([A-Za-z0-9._~+/\-]{20,}=*)'), 1),
    ('cli-password', re.compile(r'(?:^|\s)(?:-u|--user)\s+["\']?[^\s:"\'$`]+:([^\s"\'@`)]{4,})'), 1),  # curl -u user:pass
    ('cli-password', re.compile(r'\b(?:mysql|mysqldump|mariadb|mysqladmin)\b[^\n|;&]*?\s-p([^\s"\'`$][^\s"\'`)]{3,})'), 1),
]
_KEYWORDS = r'(?:SECRET|TOKEN|PASSWORD|PASSWD|PASSPHRASE|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIALS?|AUTH|DSN|CONN(?:ECTION)?_?STR(?:ING)?)'
# .env / shell style, case-sensitive so ordinary code isn't hit: UPPER_NAME=value
ENV_ASSIGN = re.compile(r'(?m)^[ \t]*(?:export[ \t]+)?[A-Z0-9_]{0,40}' + _KEYWORDS + r'[A-Z0-9_]{0,40}[ \t]*=[ \t]*["\']?([^\s"\'#]{6,})')
# JSON / YAML / code with a quoted value: "api_key": "value". Anchored on the keyword (fast).
QUOTED_ASSIGN = re.compile(r'(?i)' + _KEYWORDS + r'[A-Za-z0-9_.\-]{0,40}["\']?[ \t]*[:=][ \t]*(["\'])([^"\'\s]{6,})\1')
# UPPER_NAME ending in KEY (APP_KEY, MASTER_KEY): env style only, where it is rarely anything but a secret
KEY_ASSIGN = re.compile(r'(?m)^[ \t]*(?:export[ \t]+)?(?![A-Z0-9_]*(?:PUBLIC|PUBLISHABLE|LOOKUP|SORT|CACHE|PARTITION))'
                        r'[A-Z0-9_]{0,40}KEY[ \t]*=[ \t]*["\']?([^\s"\'#]{12,})')
# YAML / ini with an unquoted value: password: hunter2x
YAML_ASSIGN = re.compile(r'(?im)^[ \t]*[A-Za-z0-9_.\-]*(?:password|passwd|secret|token|api_?key)[A-Za-z0-9_.\-]*'
                         r'[ \t]*:[ \t]+([^\s"\'#{}\[\],;]{6,})[ \t]*$')
BLOB = re.compile(r'[A-Za-z0-9+/=\s]+')


def _masked(v):
    return '[REDACTED' in v or set(v) <= {'*'}


def _plausible(v):
    """Skip assignment values that clearly aren't literal secrets."""
    if _masked(v) or v.startswith(('$', '<', '{', '%')) or v.isdigit():
        return False
    low = v.lower()
    if low in ('true', 'false', 'null', 'none', 'undefined', 'changeme', 'xxxxxx', 'pass', 'password', 'passwd',
               'secret', 'token', 'mypassword', 'yourpassword', 'your_password', 'your-password', 'apikey', 'api_key',
               'your_token', 'your-token', 'your_api_key', 'your-api-key', 'mypass', 'mysecret', 'hunter2'):
        return False
    if re.fullmatch(r'[A-Z][A-Z0-9_]*', v) or re.fullmatch(r'(?i)(?:my|your)[a-z_\-]*', v):
        return False  # placeholders: API_KEY, MIGADU_USER, myPassword
    if '(' in v or v.endswith(';') or re.fullmatch(r'[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+', v):
        return False  # code: os.getenv(...), request.headers.token, x;
    return not ('env' in low and ('.' in v or '(' in v))  # process.env.X, os.getenv(...)


LABELS = {}     # secret -> non-secret hint (variable name, token prefix, user@host), for the leak ledger
PENDING = []    # (kind, secret) masked by redact_line since the last _record()


def _name(m):
    return re.split(r'[\s:=]', m.group(0).strip().replace('export ', ''), 1)[0].strip('"\'')[:60]


def find_secrets(s):
    """Return [(kind, secret)] found in a decoded string."""
    out = []
    if not isinstance(s, str) or len(s) < 8:
        return out
    for kind, rx, g in PATTERNS:
        for m in rx.finditer(s):
            v = m.group(g)
            if not _masked(m.group(0)) and not _masked(v) and (g == 0 or _plausible(v)):
                out.append((kind, v))
                if kind == 'url-password':
                    LABELS.setdefault(v, set()).add(re.sub(r':[^:@]*@', '@', m.group(0))[:80])  # scheme://user@ , without the password
                else:
                    pm = re.match(r'[A-Za-z]{2,}[_\-.]?(?:live|test|proj|v1)?[_\-]?', m.group(0))
                    LABELS.setdefault(v, set()).add(pm.group(0) + '…' if g == 0 and pm else kind)
    for rx in (ENV_ASSIGN, KEY_ASSIGN):
        for m in rx.finditer(s):
            if _plausible(m.group(1)) and not (rx is KEY_ASSIGN and re.fullmatch(r'[a-z][a-z0-9_\-]*', m.group(1))):
                out.append(('assignment', m.group(1)))
                LABELS.setdefault(m.group(1), set()).add(_name(m))
    for m in YAML_ASSIGN.finditer(s):
        v = m.group(1)  # unquoted: also needs a digit, symbol or mixed case, so "password: required" is left alone
        if _plausible(v) and (re.search(r'[\d\W_]', v) or (v.lower() != v and v.upper() != v)):
            out.append(('assignment', v))
            LABELS.setdefault(v, set()).add(_name(m))
    for m in QUOTED_ASSIGN.finditer(s):
        if _plausible(m.group(2)):
            out.append(('assignment', m.group(2)))
            LABELS.setdefault(m.group(2), set()).add(_name(m))
    return out


def _strings(o, key=None):
    if isinstance(o, str):
        if not (len(o) > 20000 and (key in ('data', 'base64') or BLOB.fullmatch(o[:20000]))):  # skip base64 blobs
            yield o
    elif isinstance(o, list):
        for x in o:
            yield from _strings(x, key)
    elif isinstance(o, dict):
        for k, v in o.items():
            yield from _strings(v, k)


def mask(n, kind):
    tag = f'[REDACTED:{kind}]'
    return (tag + '*' * (n - len(tag)) if n >= len(tag) else '*' * n).encode()


def _merge(ranges):
    ranges = sorted(ranges, key=lambda r: (r[0], -(r[1] - r[0])))
    merged = []
    for s, e, k in ranges:
        if merged and s <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e, k])
    return merged


def redact_line(raw, counts):
    """Return raw (bytes, no newline) with every secret masked at the same byte length,
    or None if nothing changed."""
    try:
        obj = json.loads(raw.decode('utf-8', 'surrogateescape'))
    except Exception:
        return None
    found = []
    for s in _strings(obj):
        found += find_secrets(s)
    if not found:
        return None
    # Locate every occurrence in the ORIGINAL line first, then mask the union of the ranges,
    # so one replacement can never hide another secret from being found.
    ranges = []
    for kind, secret in set(found):
        forms = {json.dumps(secret)[1:-1], json.dumps(secret, ensure_ascii=False)[1:-1]}
        hits = []
        for f in forms:
            b = f.encode('utf-8', 'surrogateescape')
            hits += [(m.start(), m.end(), kind) for m in re.finditer(re.escape(b), raw)] if b else []
        if not hits and '\n' in secret:  # e.g. a private key escaped twice: mask each long line
            for p in secret.split('\n'):
                b = p.encode('utf-8', 'surrogateescape')
                if len(b) >= 8:
                    hits += [(m.start(), m.end(), kind) for m in re.finditer(re.escape(b), raw)]
        if hits:
            counts[kind] = counts.get(kind, 0) + 1
            ranges += hits
            PENDING.append((kind, secret))
    if not ranges:
        return None
    new = bytearray(raw)
    for s, e, k in _merge(ranges):
        new[s:e] = mask(e - s, k)
    new = bytes(new)
    if new == raw:
        return None
    try:
        json.loads(new.decode('utf-8', 'surrogateescape'))
    except Exception:
        return None  # never leave a broken line
    assert len(new) == len(raw)
    return new


def _state_path(path):
    return os.path.join(STATE_DIR, hashlib.sha1(os.path.realpath(path).encode()).hexdigest())


def _load_offset(path):
    try:
        with open(_state_path(path)) as fh:
            st = json.load(fh)
        return st['offset'], st.get('ino')
    except Exception:
        return 0, None


def _save_offset(path, offset, ino):
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    tmp = _state_path(path) + '.tmp'
    with open(tmp, 'w') as fh:
        json.dump({'path': os.path.realpath(path), 'offset': offset, 'ino': ino}, fh)
    os.replace(tmp, _state_path(path))


def redact_file(path, dry_run=False, full=False):
    """Mask secrets in place, from the saved offset to the last complete line. Returns counts."""
    counts = {}
    try:
        fd = os.open(path, os.O_RDONLY if dry_run else os.O_RDWR)
    except OSError as e:
        print(f'skip {path}: {e}', file=sys.stderr)
        return counts
    try:
        st = os.fstat(fd)
        start, ino = (0, None) if (full or dry_run) else _load_offset(path)
        if ino != st.st_ino or start > st.st_size:
            start = 0
        pos = start
        with os.fdopen(os.dup(fd), 'rb') as fh:
            fh.seek(start)
            while True:
                raw = fh.readline()
                if not raw or not raw.endswith(b'\n'):
                    break  # EOF, or a line still being written: leave it for next time
                new = redact_line(raw[:-1], counts)
                if new is not None and not dry_run:
                    os.pwrite(fd, new, pos)
                pos += len(raw)
        _record(path)
        if not dry_run:
            os.fsync(fd)
            _save_offset(path, pos, st.st_ino)
    finally:
        os.close(fd)
    return counts


CLAUDE = os.path.expanduser('~/.claude')
TEXT_MAX = 50_000_000


def redact_text_file(path, dry_run=False, full=False):
    """Mask secrets in a file that is not a transcript (tool output, file snapshot, pasted text,
    memory note): whole-file scan, same-length masks in place, skipped while unchanged."""
    counts = {}
    try:
        st = os.stat(path)
        if st.st_size == 0 or st.st_size > TEXT_MAX:
            return counts
        stamp = [st.st_ino, st.st_size, st.st_mtime_ns]
        if not (full or dry_run):
            try:
                with open(_state_path(path)) as fh:
                    if json.load(fh).get('stamp') == stamp:
                        return counts
            except Exception:
                pass
        with open(path, 'rb') as fh:
            raw = fh.read()
    except OSError:
        return counts
    if b'\0' in raw[:8192]:
        return counts  # binary (PDF, image...)
    text = raw.decode('utf-8', 'surrogateescape')
    ranges = []
    if path.endswith('.json'):  # values are quoted and escaped: scan it like a transcript line
        new = redact_line(raw, counts)
        if new is not None:
            i = 0
            while i < len(raw):
                if raw[i] != new[i]:
                    j = i
                    while j < len(raw) and raw[j] != new[j]:
                        j += 1
                    ranges.append((i, j, None))
                    i = j
                i += 1
        text = ''
    for kind, secret in set(find_secrets(text)):
        b = secret.encode('utf-8', 'surrogateescape')
        hits = [(m.start(), m.end(), kind) for m in re.finditer(re.escape(b), raw)] if len(b) >= 3 else []
        if hits:
            counts[kind] = counts.get(kind, 0) + 1
            ranges += hits
            PENDING.append((kind, secret))
    _record(path)
    if ranges and not dry_run:
        fd = os.open(path, os.O_WRONLY)
        try:
            for s, e, k in _merge(ranges):  # only the secret bytes: never rewrite the rest of the file
                os.pwrite(fd, new[s:e] if k is None else mask(e - s, k), s)
            os.fsync(fd)
        finally:
            os.close(fd)
        st = os.stat(path)
        stamp = [st.st_ino, st.st_size, st.st_mtime_ns]
    if not dry_run:
        os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
        with open(_state_path(path), 'w') as fh:
            json.dump({'path': os.path.realpath(path), 'stamp': stamp}, fh)
    return counts


def other_stores(session_id=None):
    """Files outside the session transcripts where secrets end up: (path, is_jsonl).
    With session_id, only what that session writes. Never Claude's own credentials or config
    (.credentials.json, ~/.claude.json, settings, sessions/, daemon/): masking them breaks login."""
    g = lambda p: glob.glob(os.path.join(CLAUDE, p), recursive=True)
    out = [(os.path.join(CLAUDE, 'history.jsonl'), True)]  # prompts you typed or pasted
    sid = session_id or '*'
    out += [(p, True) for p in g(f'projects/*/{sid}/**/*.jsonl.record')]       # subagent model calls
    out += [(p, False) for p in g(f'projects/*/{sid}/tool-results/**/*')]      # large tool outputs
    out += [(p, False) for p in g(f'file-history/{sid}/**/*')]                 # snapshots of edited files
    if not session_id:
        out += [(p, False) for p in g('projects/*/memory/**/*.md')]           # memory, re-sent every session
        out += [(p, False) for p in g('paste-cache/**/*')]
        out += [(p, True) for p in g('jobs/**/*.jsonl')] + [(p, False) for p in g('jobs/**/*.json')]
    return [(p, j) for p, j in out if os.path.isfile(p)]


def redact_any(path, is_jsonl, dry_run=False, full=False):
    return redact_file(path, dry_run, full) if is_jsonl else redact_text_file(path, dry_run, full)


LEDGER = 'leaks.jsonl'


def fingerprint(secret):
    """Salted hash: identifies a secret again without storing it (the salt never leaves this machine)."""
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    sp = os.path.join(STATE_DIR, 'salt')
    try:
        salt = open(sp, 'rb').read()
    except OSError:
        salt = os.urandom(32)
        fd = os.open(sp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, salt); os.close(fd)
        salt = open(sp, 'rb').read()
    return hashlib.sha256(salt + secret.encode('utf-8', 'surrogateescape')).hexdigest()[:24]


def _record(path):
    """Append what was just found in path to the leak ledger: kind, hint, fingerprint. Never the value."""
    if not PENDING:
        return
    rows = {(fingerprint(v), k, ' / '.join(sorted(LABELS.get(v) or {k}))) for k, v in PENDING}
    PENDING.clear()
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    fd = os.open(os.path.join(STATE_DIR, LEDGER), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, 'a') as fh:
        for fp, kind, label in sorted(rows):
            fh.write(json.dumps({'fp': fp, 'kind': kind, 'label': label, 'file': path,
                                 'at': time.strftime('%Y-%m-%d')}) + '\n')


LIVE_GLOBS = ['~/.env*', '~/.config/**/*.env', '~/.config/**/*.key', '~/.config/**/*credentials*', '~/.aws/credentials',
              '~/.netrc', '~/.npmrc', '~/.pypirc', '~/.git-credentials', '~/.docker/config.json']


def live_secrets(roots):
    """{fingerprint: where} for secrets in use now: .env/key files under roots and ~/.config, and the environment."""
    found = {}
    def add(v, where):
        if len(v) >= 6 and _plausible(v):
            found.setdefault(fingerprint(v), where)
    for k, v in os.environ.items():
        add(v, f'env ${k}')
    files = set()
    for g in LIVE_GLOBS:
        files.update(glob.glob(os.path.expanduser(g), recursive=True))
    skip = {'.git', 'node_modules', '.venv', 'venv', '__pycache__', 'dist', 'build', '.cache', 'target'}
    for root in roots:
        for dp, dirs, fs in os.walk(os.path.expanduser(root)):
            dirs[:] = [d for d in dirs if d not in skip]
            files.update(os.path.join(dp, f) for f in fs
                         if re.match(r'^(?:\.env(?:\..+)?|.+\.env|.+\.key|.*credentials.*|secrets?\..+)$', f)
                         and not f.endswith(('.example', '.sample', '.template', '.dist', '.pub')))
    for f in sorted(files):
        try:
            if not os.path.isfile(f) or os.path.getsize(f) > 1_000_000:
                continue
            text = open(f, errors='ignore').read()
        except OSError:
            continue
        where = f.replace(os.path.expanduser('~'), '~')
        for line in text.splitlines():  # every KEY=value, plus anything shaped like a secret
            m = re.match(r'^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*[=:]\s*["\']?(.*?)["\']?\s*$', line)
            if m:
                add(m.group(2), f'{where} ({m.group(1)})')
        for _, v in find_secrets(text):
            add(v, where)
        if f.endswith('.key') or 'PRIVATE KEY' in text:
            add(text.strip(), where)
    return found


def rotation_report(roots):
    try:
        rows = [json.loads(l) for l in open(os.path.join(STATE_DIR, LEDGER))]
    except OSError:
        print('No leak ledger yet: it fills as redact.py masks secrets (0.3.1+).')
        return 0
    leaks = {}
    for r in rows:
        e = leaks.setdefault(r['fp'], {'kind': r['kind'], 'labels': set(), 'files': set(), 'first': r['at'], 'last': r['at']})
        e['labels'].update(r['label'].split(' / ')); e['files'].add(r['file'])
        e['first'], e['last'] = min(e['first'], r['at']), max(e['last'], r['at'])
    live = live_secrets(roots)
    still = [(fp, e) for fp, e in leaks.items() if fp in live]
    print(f'{len(leaks)} distinct secrets seen in Claude Code files; {len(still)} of them are STILL IN USE on this machine.\n')
    for fp, e in sorted(still, key=lambda x: -len(x[1]['files'])):
        sessions = {re.sub(r'.*/([0-9a-f-]{36}).*', r'\1', f) for f in e['files']}
        print(f"ROTATE  {e['kind']:14} {', '.join(sorted(e['labels']))[:60]:60}  in {len(e['files'])} files "
              f"({len(sessions)} sessions), {e['first']}..{e['last']}\n        still live in: {live[fp]}")
    gone = len(leaks) - len(still)
    if gone:
        print(f'\n{gone} others were not found in your .env/key files or environment: already rotated, or kept '
              'somewhere this check does not look (a password manager, a dashboard). Kinds: ' +
              ', '.join(f'{k}={n}' for k, n in sorted(collections.Counter(
                  e['kind'] for fp, e in leaks.items() if fp not in live).items())))
    return 0


def worker(path, delay):
    """One detached worker per transcript; it keeps going while the file grows."""
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    lock = open(_state_path(path) + '.lock', 'w')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return 0  # another worker is on it and will pick up our bytes
    for _ in range(30):
        time.sleep(delay)
        redact_file(path)
        off, _ = _load_offset(path)
        try:
            if os.path.getsize(path) <= off:
                break
        except OSError:
            break
    sid = os.path.basename(path)[:-len('.jsonl')]
    if re.fullmatch(r'[0-9a-f-]{36}', sid):  # main transcript: also what this session wrote elsewhere
        for p, is_jsonl in other_stores(sid):
            redact_any(p, is_jsonl)
    return 0


def hook_mode():
    if os.environ.get('SESSION_TOOLS_REDACT_LIVE', '1') == '0':
        return 0
    try:
        path = json.load(sys.stdin).get('transcript_path') or ''
    except Exception:
        return 0
    root = os.path.realpath(os.path.expanduser('~/.claude'))
    if not path.endswith('.jsonl') or not os.path.realpath(path).startswith(root + os.sep) or not os.path.isfile(path):
        return 0
    # Detach: the tool result / message lands in the transcript just after the hook returns.
    subprocess.Popen([sys.executable, os.path.abspath(__file__), '--worker', path],
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     start_new_session=True)
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('files', nargs='*')
    ap.add_argument('--all', action='store_true')
    ap.add_argument('--dry-run', action='store_true')
    ap.add_argument('--full', action='store_true')
    ap.add_argument('--hook', action='store_true')
    ap.add_argument('--transcripts-only', action='store_true', help='with --all: skip the other stores')
    ap.add_argument('--worker')
    ap.add_argument('--rotation', nargs='*', metavar='ROOT',
                    help='which secrets seen in Claude Code files are still in use (default roots: ~/git ~/code ~/projects ~/work)')
    a = ap.parse_args()
    if a.hook:
        return hook_mode()
    if a.worker:
        return worker(a.worker, 2.0)
    if a.rotation is not None:
        return rotation_report(a.rotation or ['~/git', '~/code', '~/projects', '~/work', '~/src'])
    files = {f: not f.endswith(('.md', '.txt')) for f in a.files}
    if a.all:
        files.update((f, True) for f in glob.glob(os.path.join(CLAUDE, 'projects/**/*.jsonl'), recursive=True))
        if not a.transcripts_only:
            files.update(other_stores())
    if not files:
        ap.error('give transcript files or --all')
    total, touched = {}, 0
    for f in sorted(files):
        c = redact_any(f, files[f], a.dry_run, a.full)
        if c:
            touched += 1
            print(f'{"would redact" if a.dry_run else "redacted"} {sum(c.values()):>4}  {f}  '
                  f'({", ".join(f"{k}={v}" for k, v in sorted(c.items()))})', flush=True)
            for k, v in c.items():
                total[k] = total.get(k, 0) + v
    print(f'{len(files)} files scanned, {touched} with secrets, '
          f'{sum(total.values())} {"would be " if a.dry_run else ""}redacted'
          + (f' ({", ".join(f"{k}={v}" for k, v in sorted(total.items()))})' if total else ''))
    return 0


if __name__ == '__main__':
    sys.exit(main())
