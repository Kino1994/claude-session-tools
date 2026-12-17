#!/usr/bin/env python3
"""Redact secrets in Claude Code session transcripts (~/.claude/projects/**/*.jsonl),
historical or live.

Usage:
  redact.py [FILE ...]      redact the given transcripts
  redact.py --all           redact every transcript under ~/.claude/projects
  redact.py --dry-run ...   only report what would be redacted (never prints secrets)
  redact.py --full ...      rescan from the start, ignoring the saved offsets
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
import argparse, fcntl, glob, hashlib, json, os, re, subprocess, sys, time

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
    ('url-password', re.compile(r'\b[a-zA-Z][a-zA-Z0-9+.\-]*://[^\s:/@"\']+:([^\s@/"\']{3,})@'), 1),
]
_KEYWORDS = r'(?:SECRET|TOKEN|PASSWORD|PASSWD|PASSPHRASE|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIALS?|AUTH|DSN|CONN(?:ECTION)?_?STR(?:ING)?)'
# .env / shell style, case-sensitive so ordinary code isn't hit: UPPER_NAME=value
ENV_ASSIGN = re.compile(r'(?m)^[ \t]*(?:export[ \t]+)?[A-Z0-9_]{0,40}' + _KEYWORDS + r'[A-Z0-9_]{0,40}[ \t]*=[ \t]*["\']?([^\s"\'#]{6,})')
# JSON / YAML / code with a quoted value: "api_key": "value". Anchored on the keyword (fast).
QUOTED_ASSIGN = re.compile(r'(?i)' + _KEYWORDS + r'[A-Za-z0-9_.\-]{0,40}["\']?[ \t]*[:=][ \t]*(["\'])([^"\'\s]{6,})\1')
BLOB = re.compile(r'[A-Za-z0-9+/=\s]+')


def _masked(v):
    return '[REDACTED' in v or set(v) <= {'*'}


def _plausible(v):
    """Skip assignment values that clearly aren't literal secrets."""
    if _masked(v) or v.startswith(('$', '<', '{', '%')) or v.isdigit():
        return False
    low = v.lower()
    if low in ('true', 'false', 'null', 'none', 'undefined', 'changeme', 'xxxxxx'):
        return False
    return not ('env' in low and ('.' in v or '(' in v))  # process.env.X, os.getenv(...)


def find_secrets(s):
    """Return [(kind, secret)] found in a decoded string."""
    out = []
    if not isinstance(s, str) or len(s) < 8:
        return out
    for kind, rx, g in PATTERNS:
        for m in rx.finditer(s):
            v = m.group(g)
            if not _masked(m.group(0)) and not _masked(v):
                out.append((kind, v))
    for m in ENV_ASSIGN.finditer(s):
        if _plausible(m.group(1)):
            out.append(('assignment', m.group(1)))
    for m in QUOTED_ASSIGN.finditer(s):
        if _plausible(m.group(2)):
            out.append(('assignment', m.group(2)))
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
    if not ranges:
        return None
    ranges.sort(key=lambda r: (r[0], -(r[1] - r[0])))
    merged = []
    for s, e, k in ranges:
        if merged and s <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e, k])
    new = bytearray(raw)
    for s, e, k in merged:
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
        if not dry_run:
            os.fsync(fd)
            _save_offset(path, pos, st.st_ino)
    finally:
        os.close(fd)
    return counts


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
    ap.add_argument('--worker')
    a = ap.parse_args()
    if a.hook:
        return hook_mode()
    if a.worker:
        return worker(a.worker, 2.0)
    files = list(a.files)
    if a.all:
        files += glob.glob(os.path.expanduser('~/.claude/projects/**/*.jsonl'), recursive=True)
    if not files:
        ap.error('give transcript files or --all')
    total, touched = {}, 0
    for f in sorted(set(files)):
        c = redact_file(f, a.dry_run, a.full)
        if c:
            touched += 1
            print(f'{"would redact" if a.dry_run else "redacted"} {sum(c.values()):>4}  {f}  '
                  f'({", ".join(f"{k}={v}" for k, v in sorted(c.items()))})', flush=True)
            for k, v in c.items():
                total[k] = total.get(k, 0) + v
    print(f'{len(set(files))} transcripts scanned, {touched} with secrets, '
          f'{sum(total.values())} {"would be " if a.dry_run else ""}redacted'
          + (f' ({", ".join(f"{k}={v}" for k, v in sorted(total.items()))})' if total else ''))
    return 0


if __name__ == '__main__':
    sys.exit(main())
