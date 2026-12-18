#!/usr/bin/env python3
"""Run: python3 tests/test_secrets.py"""
import json, os, subprocess, sys, tempfile
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GUARD = os.path.join(ROOT, 'hooks', 'guard_secrets.py')
sys.path.insert(0, os.path.join(ROOT, 'skills', 'redact-transcripts'))
import redact

def guard(tool, cwd=None, **ti):
    env = {k: v for k, v in os.environ.items() if k != 'SESSION_TOOLS_ALLOW_SECRET_READS'}
    payload = {'tool_name': tool, 'tool_input': ti, **({'cwd': cwd} if cwd else {})}
    r = subprocess.run([sys.executable, GUARD], input=json.dumps(payload),
                       capture_output=True, text=True, env=env)
    return r.stdout.strip() != ''

fails = 0
def check(cond, label):
    global fails
    if not cond: fails += 1; print('FAIL', label)

for t, ti in [('Read', {'file_path': '/x/.env'}), ('Read', {'file_path': '/x/.env.local'}),
              ('Read', {'file_path': '/home/u/.ssh/id_ed25519'}), ('Read', {'file_path': '/home/u/.aws/credentials'}),
              ('Bash', {'command': 'cat .env'}), ('Bash', {'command': 'cd app && grep KEY .env.production'}),
              ('Bash', {'command': 'printenv'}), ('Bash', {'command': 'env | sort'}), ('Bash', {'command': 'tail -n5 < .env'}),
              ('Bash', {'command': 'python3 -c "print(open(\'.env\').read())" .env'}), ('Grep', {'pattern': 'x', 'path': '.env'})]:
    check(guard(t, **ti), f'should block {t} {ti}')
for t, ti in [('Read', {'file_path': '/x/.env.example'}), ('Read', {'file_path': '/x/README.md'}),
              ('Read', {'file_path': '/home/u/.ssh/id_ed25519.pub'}), ('Bash', {'command': 'source .env && npm test'}),
              ('Bash', {'command': 'cut -d= -f1 .env'}), ('Bash', {'command': 'env FOO=1 make'}),
              ('Bash', {'command': 'docker run --env-file .env img'}), ('Bash', {'command': 'git status'})]:
    check(not guard(t, **ti), f'should allow {t} {ti}')

# Text the shell never runs: heredoc bodies and backticks inside single quotes
check(not guard('Bash', command="cat > notes.md <<'EOF'\nUse `env` or `printenv` to debug.\nEOF"), 'heredoc body as command')
check(not guard('Bash', command="git commit -m 'guard: deny `env` dumps'"), 'single-quoted backticks as command')
check(guard('Bash', command='echo "$(env)"'), 'should block $(env)')
check(guard('Bash', command='echo "`printenv`"'), 'should block double-quoted backticks')
check(guard('Bash', command="cat <<EOF\nx\nEOF\ncat .env"), 'should block command after heredoc')

# Inline code, nested shells and recursive searches over a folder that holds a .env
with tempfile.TemporaryDirectory() as d:
    os.makedirs(os.path.join(d, 'sub'))
    for f, body in (('.env', 'FAKE=1\n'), ('sub/.env.local', 'FAKE=1\n'), ('app.py', 'FAKE\n')):
        open(os.path.join(d, f), 'w').write(body)
    subprocess.run(['git', 'init', '-q', d]); open(os.path.join(d, '.gitignore'), 'w').write('.env*\n')
    B = lambda c: ('Bash', {'command': c})
    for t, ti in [B('python3 -c "print(open(\'.env\').read())"'), B("python3 -c 'import os; print(open(\".env\").read())'"),
                  B('python3 -c "print(open(\\".env\\").read())"'), B("node -e \"console.log(require('fs').readFileSync('.env','utf8'))\""), B("node -p \"require('fs').readFileSync('.env','utf8')\""),
                  B("python3 -c 'import os; print(os.environ)'"), B("node -e 'console.log(process.env)'"),
                  B("bash -c 'cat .env'"), B('python3 - <<EOF\nprint(open(".env").read())\nEOF'),
                  B('grep -r FAKE .'), B('grep -rn FAKE'), B('grep -R FAKE sub'), B('rg -uu FAKE'),
                  B('rg --hidden --no-ignore FAKE'), ('Grep', {'pattern': 'FAKE', 'output_mode': 'content'})]:
        check(guard(t, cwd=d, **ti), f'should block {t} {ti}')
    for t, ti in [B('grep -rl FAKE .'), B("grep -r --exclude='.env*' FAKE ."), B('grep -r FAKE --include=*.py .'),
                  B('rg FAKE'), B('rg --hidden FAKE'), B("rg -uu -g '!.env*' FAKE"), B('rg -t py FAKE'),
                  B('grep FAKE app.py'), B('python3 -c "print(1+1)"'), B('python3 manage.py runserver'),
                  B("python3 -c 'import os; k=dict(l.split(\"=\",1) for l in open(\".env\")); call(k)'"),
                  B("python3 - <<'EOF'\ns=open('README.md').read().replace('.env', '.env.local')\nEOF"),
                  B("set -a; . ./.env; set +a; curl -s api | python3 -c 'import json,sys; print(json.load(sys.stdin))'"),
                  B("grep -c KEY .env"), B('grep -rn "\\.env" src/'), B("grep -oE '^[A-Z_]+' .env"),
                  B("python3 -c 'import os; print(os.environ[\"HOME\"])'"), B('cp .env.example .env'),
                  ('Grep', {'pattern': 'FAKE'}), ('Grep', {'pattern': 'FAKE', 'output_mode': 'content', 'glob': '*.py'}),
                  ('Grep', {'pattern': 'FAKE', 'output_mode': 'content', 'type': 'py'})]:
        check(not guard(t, cwd=d, **ti), f'should allow {t} {ti}')


def red(text):
    c = {}
    raw = json.dumps({'t': text}).encode()
    new = redact.redact_line(raw, c) or raw
    return json.loads(new)['t'], raw, new

txt = ('OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz0123456789\nDEBUG=true\nDB_PASSWORD="hunter2hunter2"\n'
       'url postgres://bob:s3cretpw@db:5432/x\n{"api_key": "abcd1234efgh"}\nmax_tokens=4096\n'
       'token = os.getenv("X")\nAKIAIOSFODNN7EXAMPLE\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAxyz\nabcdefghij\n-----END RSA PRIVATE KEY-----')
s, raw, new = red(txt)
for secret in ('sk-proj-abc', 'hunter2', 's3cretpw', 'abcd1234efgh', 'AKIAIOSFODNN7EXAMPLE', 'MIIEpAIBAAKCAQEAxyz'):
    check(secret not in s, f'leaked {secret}')
for keep in ('DEBUG=true', 'max_tokens=4096', 'os.getenv("X")', 'postgres://bob:', '@db:5432'):
    check(keep in s, f'over-redacted {keep}')
check(len(new) == len(raw), 'length changed')
check(redact.redact_line(new, {}) is None, 'not idempotent')

with tempfile.TemporaryDirectory() as d:
    redact.STATE_DIR = os.path.join(d, 'state')
    f = os.path.join(d, 's.jsonl')
    lines = [{'type': 'user', 'message': {'content': [{'type': 'tool_result', 'content': 'GITHUB_TOKEN=ghp_' + 'a' * 36}]}},
             {'type': 'assistant', 'message': {'content': 'nothing here'}}]
    raw = [json.dumps(l) + '\n' for l in lines] + ['not json\n']
    open(f, 'w').writelines(raw); os.chmod(f, 0o600)
    ino, size = os.stat(f).st_ino, os.path.getsize(f)
    cnt = redact.redact_file(f)
    out = open(f).read().splitlines(True)
    check(sum(cnt.values()) >= 1 and 'ghp_' not in out[0], 'file not redacted')
    check(out[1] == raw[1] and out[2] == raw[2], 'untouched lines changed')
    check(json.loads(out[0])['type'] == 'user', 'invalid json after redaction')
    check(os.stat(f).st_ino == ino and os.path.getsize(f) == size, 'inode/size changed')
    check(oct(os.stat(f).st_mode & 0o777) == '0o600', 'mode not kept')
    # live: append a new line plus a partial one; only the complete new line is processed
    with open(f, 'a') as fh:
        fh.write(json.dumps({'x': 'STRIPE_KEY=sk_live_' + 'b' * 24}) + '\n' + '{"partial": "sk_live_' + 'c' * 24)
    cnt = redact.redact_file(f)
    data = open(f).read()
    check(cnt == {'stripe': 1} or sum(cnt.values()) >= 1, f'incremental scan missed: {cnt}')
    check('sk_live_bbbb' not in data and 'sk_live_cccc' in data, 'partial line touched or new line missed')
    check(redact.redact_file(f) == {}, 'rescanned old bytes')
print('OK' if not fails else f'{fails} failures'); sys.exit(1 if fails else 0)
