#!/usr/bin/env python3
"""Mask secrets in command output before the model sees it.

  mask.py [-f FILE ...]                 filter: stdin -> stdout, secrets masked
  mask.py [-f FILE ...] -- CMD [ARG...]  envmask: run CMD with FILEs loaded into its environment and
                                         mask its stdout/stderr; the exit code is CMD's

What gets masked:
  * values of KEY=value / KEY: value lines (shown as KEY=[REDACTED:n chars]), so `cat .env` still
    tells you which keys exist and whether they are set;
  * anything shaped like a secret (API keys, tokens, Bearer headers, user:pass@ URLs, private keys);
  * the exact values from the -f files and from secret-named environment variables (…KEY, …TOKEN,
    …SECRET, …PASSWORD), wherever they appear in the output, e.g. echoed back by a server.

The guard (guard_secrets.py) rewrites commands that would print secret files through this filter,
so they run instead of being denied.
"""
import os, re, subprocess, sys, threading

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), 'skills', 'redact-transcripts'))
from redact import find_secrets  # noqa: E402

SECRET_NAME = re.compile(r'(?i)KEY|TOKEN|SECRET|PASSW(?:OR)?D|PASSPHRASE|CREDENTIAL|AUTH|DSN|PRIVATE|_PW\b')
ASSIGN = re.compile(r'^(\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_.\-]*\s*[=:]\s*)(["\']?)(.*?)\2(\s*(?:#.*)?)$')
PEM = re.compile(r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----')


def parse_env_file(path):
    out = {}
    try:
        text = open(os.path.expanduser(path), errors='replace').read()
    except OSError as e:
        print(f'mask.py: cannot read {path}: {e.strerror}', file=sys.stderr)
        return out
    for line in text.splitlines():
        m = re.match(r'^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(["\']?)(.*?)\2\s*$', line)
        if m:
            out[m.group(1)] = m.group(3)
    return out


def known_values(env_files, extra_env=None):
    vals = set()
    for k, v in list(os.environ.items()) + list((extra_env or {}).items()):
        if SECRET_NAME.search(k) and len(v) >= 6:
            vals.add(v)
    for f in env_files:
        vals.update(v for v in parse_env_file(f).values() if len(v) >= 4)
    return sorted(vals, key=len, reverse=True)  # longest first, so a value never leaks a longer one's tail


def harmless(name, v):
    """Values worth showing: flags, numbers, plain URLs, short words, unless the name says secret."""
    if SECRET_NAME.search(name):
        return False
    return bool(re.fullmatch(r'(?i)true|false|yes|no|on|off|null|none|-?\d+(?:\.\d+)?|[a-z][a-z\-]{0,15}', v) or
                re.fullmatch(r'https?://[^\s@:/]+(?::\d+)?(?:/[^\s@?]*)?', v) or len(v) <= 3)


class Masker:
    def __init__(self, values, mask_assignments=True):
        self.values = [v for v in values if v]
        self.mask_assignments = mask_assignments  # every KEY=value, for output read from a secret source
        self.in_pem = False

    def line(self, s):
        if PEM.search(s):  # private key blocks: keep the BEGIN/END lines, mask the body
            self.in_pem = True
            return s
        if self.in_pem:
            if '-----END' in s:
                self.in_pem = False
                return s
            return '[REDACTED:private-key-line]' + ('\n' if s.endswith('\n') else '')
        for v in self.values:
            if v in s:
                s = s.replace(v, f'[REDACTED:{len(v)} chars]')
        m = ASSIGN.match(s.rstrip('\n')) if self.mask_assignments else None
        if m and m.group(3) and not m.group(3).startswith('[REDACTED') and not m.group(3).startswith('$') \
                and not harmless(m.group(1), m.group(3)):
            nl = '\n' if s.endswith('\n') else ''
            return f'{m.group(1)}{m.group(2)}[REDACTED:{len(m.group(3))} chars]{m.group(2)}{m.group(4)}{nl}'
        for _, v in sorted(set(find_secrets(s)), key=lambda x: -len(x[1])):
            s = s.replace(v, f'[REDACTED:{len(v)} chars]')
        return s


def pump(src, dst, masker, lock):
    for raw in iter(src.readline, b''):
        out = masker.line(raw.decode('utf-8', 'replace'))
        with lock:
            dst.write(out)
            dst.flush()


def main(argv):
    files, cmd = [], None
    i = 0
    while i < len(argv):
        if argv[i] == '--':
            cmd = argv[i + 1:]
            break
        if argv[i] in ('-f', '--env-file') and i + 1 < len(argv):
            files.append(argv[i + 1]); i += 2; continue
        if argv[i] in ('-h', '--help'):
            print(__doc__); return 0
        files.append(argv[i]); i += 1  # bare args before -- are env files too
    if cmd is None:  # filter mode
        m = Masker(known_values(files))
        for raw in sys.stdin.buffer:
            sys.stdout.write(m.line(raw.decode('utf-8', 'replace')))
        sys.stdout.flush()
        return 0
    if not cmd:
        print('mask.py: nothing to run after --', file=sys.stderr)
        return 2
    env = dict(os.environ)
    loaded = {}
    for f in files:
        loaded.update(parse_env_file(f))
    env.update(loaded)
    m = Masker(known_values(files, loaded))
    try:
        p = subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=sys.stdin)
    except OSError as e:
        print(f'mask.py: {cmd[0]}: {e.strerror}', file=sys.stderr)
        return 127
    lock = threading.Lock()
    ts = [threading.Thread(target=pump, args=(p.stdout, sys.stdout, m, lock)),
          threading.Thread(target=pump, args=(p.stderr, sys.stderr, m, lock))]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return p.wait()


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
