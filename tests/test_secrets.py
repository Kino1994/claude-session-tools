#!/usr/bin/env python3
"""Run: python3 tests/test_secrets.py"""
import json, os, subprocess, sys, tempfile
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GUARD = os.path.join(ROOT, 'hooks', 'guard_secrets.py')
sys.path.insert(0, os.path.join(ROOT, 'skills', 'redact-transcripts'))
import redact

def guard(tool, cwd=None, **ti):
    env = {k: v for k, v in os.environ.items() if k != 'SESSION_TOOLS_ALLOW_SECRET_READS'}
    env['SESSION_TOOLS_MASK_OUTPUT'] = '0'  # deny mode: the guard's own verdict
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

# 0.3.0 patterns: caught
for label, text in [('bearer header', 'curl -H "Authorization: Bearer abcDEF1234567890abcdef1234567890xyz" https://x'),
                    ('curl -u', 'curl -u admin:S3cr3tPassw0rd https://x'), ('mysql -p', 'mysql -uroot -pS3cretPass db'),
                    ('resend', 're_AbCdEf12_3456789012345678901234'), ('gocspx', 'GOCSPX-abcdefghijklmnopqrstuvwxyz12'),
                    ('sendgrid', 'SG.abcdefghijklmnopqrstuv.abcdefghijklmnopqrstuvwxyz0123456789ABCDE'),
                    ('telegram', '123456789:' + 'AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw1'), ('digitalocean', 'dop_v1_' + 'a' * 64),
                    ('supabase', 'sbp_' + 'a1' * 20), ('pypi', 'pypi-AgEIcHlwaS5vcmc' + 'A' * 60),
                    ('yaml', 'db_password: Xk9-pL2qq'), ('APP_KEY', 'TMB_APP_KEY=30e2aa59b6b279b6692b4deb6952')]:
    check(redact.find_secrets(text), f'missed {label}')
# ... and left alone
for text in ['postgresql://postgres:<PASSWORD>@host/db', 'postgres://u:${PGPASS}@h/d', 'Authorization: Bearer <token>',
             'Authorization: Bearer $RAILWAY_TOKEN', 'password: required', 'token: ${{ secrets.GH }}', 'mkdir -p /tmp/a/b',
             'docker run -p 8080:80 img', 'curl -u "$U:$P" x', 'curl -u MIGADU_USER:API_KEY x', 'curl --user me:myPassword x',
             'SORT_KEY=name', 'VAPID_PUBLIC_KEY=BPx9abcdefghijklmnop', 'PRO_LOOKUP_KEY="ferrovigia_pro_mes_1"',
             '{"key": "session_identifier"}', 'the bearer of bad news', 'token = request.headers.get(x)', 'heldToken = token;']:
    check(not redact.find_secrets(text), f'false positive: {text}')

# Other stores: a tool-results text file and a JSON snapshot are masked in place, binary files skipped
with tempfile.TemporaryDirectory() as d:
    redact.STATE_DIR = os.path.join(d, 'state')
    t, j, b = (os.path.join(d, n) for n in ('out.txt', 'snap.json', 'doc.pdf'))
    open(t, 'w').write('log\nSTRIPE_SECRET=sk_live_' + 'd' * 24 + '\nend\n')
    open(j, 'w').write(json.dumps({'env': 'API_KEY=abcdef123456789'}))
    open(b, 'wb').write(b'%PDF\0\0 sk_live_' + b'e' * 24)
    size = os.path.getsize(t)
    check(redact.redact_text_file(t) and 'sk_live_dddd' not in open(t).read(), 'text file not redacted')
    check(os.path.getsize(t) == size and open(t).read().startswith('log\n') and open(t).read().endswith('end\n'), 'text file damaged')
    check(redact.redact_text_file(t) == {}, 'unchanged text file rescanned')
    check(redact.redact_text_file(j) and json.load(open(j)), 'json snapshot not redacted or broken')
    check(redact.redact_text_file(b) == {}, 'binary file touched')
# Leak ledger + rotation check: fingerprints only, live secrets flagged, values never printed
import io, contextlib
with tempfile.TemporaryDirectory() as d:
    redact.STATE_DIR = os.path.join(d, 'state')
    live, gone = 'sk_live_' + 'L1v3' * 6, 'sk_live_' + 'G0n3' * 6
    f = os.path.join(d, 't.jsonl')
    open(f, 'w').write(json.dumps({'m': f'STRIPE_SECRET_KEY={live} and old {gone}'}) + '\n')
    redact.redact_file(f)
    ledger = open(os.path.join(redact.STATE_DIR, 'leaks.jsonl')).read()
    check(live not in ledger and gone not in ledger and 'STRIPE_SECRET_KEY' in ledger, 'ledger stores values or lacks hint')
    proj = os.path.join(d, 'proj'); os.makedirs(proj)
    open(os.path.join(proj, '.env'), 'w').write(f'STRIPE_SECRET_KEY={live}\n')
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        redact.rotation_report([proj])
    rep = out.getvalue()
    check('1 of them are STILL IN USE' in rep and 'ROTATE' in rep and '.env (STRIPE_SECRET_KEY)' in rep, f'rotation report: {rep}')
    check(live not in rep and gone not in rep, 'rotation report printed a secret')
# Secret-printing CLIs, refined in 0.4.3 (checked through check_bash: the verdict, not the deny)
sys.path.insert(0, os.path.join(ROOT, 'hooks'))
import guard_secrets
for c in ['docker inspect web', 'docker container inspect web', "docker inspect -f '{{json .Config.Env}}' web",
          'docker inspect --format "{{json .}}" web', 'docker compose config', 'docker compose -f prod.yml config',
          'docker-compose config', 'npm config get //registry.npmjs.org/:_authToken', 'npm config get _auth',
          'npm token list', 'railway variables', 'gh auth token', 'printenv STRIPE_KEY']:
    check(guard_secrets.check_bash(c, '/'), f'should flag {c}')
for c in ["docker inspect -f '{{.State.Status}}' web", 'docker inspect --format "{{.NetworkSettings.IPAddress}}" db',
          'docker compose config --services', 'docker compose config --volumes', 'docker-compose config -q',
          'docker compose ps', 'npm config get prefix', 'npm config get registry', 'npm config list', 'npm test']:
    check(not guard_secrets.check_bash(c, '/'), f'should not flag {c}')

# Quote-aware splitting: separators inside quotes are text, substitutions inside double quotes still run
for c in ['grep -E "(foo|env|bar)" app.log', "grep -E '(a|printenv|b)' x", 'echo "a;env"', "awk -F'|' '{print $1}' f",
          'sed -n "s/x/y/p;env" f', "sed -i 's/a/b .env/' app.py", "awk '/x.env/ {print}' log.txt",'make build 2>&1 | tail -5', 'cmd &>/dev/null && echo ok',
          'K="$(cat ~/.config/app/api.key)" ./run.sh', 'TOKEN=$(cat .env | cut -d= -f2) make deploy']:
    check(not guard('Bash', command=c), f'false positive on quoted separator: {c}')
for c in ['echo "$(env)"', 'echo "`printenv`"','ls; env', 'ls | env', 'true && printenv',
          'echo "$(echo "$(cat .env)")"', 'make 2>&1 | env', 'echo "key: $(cat .env)"']:
    check(guard('Bash', command=c), f'should block {c}')

# 0.4.4: prompt check
PROMPT = os.path.join(ROOT, 'hooks', 'check_prompt.py')
def prompt_blocked(text, **env):
    r = subprocess.run([sys.executable, PROMPT], input=json.dumps({'prompt': text}), capture_output=True, text=True,
                       env={**os.environ, **env})
    return json.loads(r.stdout) if r.stdout.strip() else None
pk = 'sk_live_' + 'P9q' * 8
out = prompt_blocked(f'here is my key {pk} use it')
check(out and out.get('decision') == 'block' and pk not in out.get('reason', ''), 'prompt with key not blocked, or echoed')
check(out and 'stripe' in out['reason'], 'block reason lacks the kind')
for text in ['deploy it', 'use $STRIPE_KEY please', 'the token is <TOKEN>', 'set your_api_key in the env',
             'postgres://user:<PASSWORD>@host/db']:
    check(prompt_blocked(text) is None, f'prompt false positive: {text}')
check(prompt_blocked(f'!secret-ok {pk}') is None, 'override marker ignored')
check(prompt_blocked(f'key {pk}', SESSION_TOOLS_PROMPT_CHECK='0') is None, 'off switch ignored')

# 0.4: PostToolUse output masking (payload shapes captured from Claude Code)
MASKER = os.path.join(ROOT, 'hooks', 'mask_output.py')
GUARD_MODE = lambda payload: subprocess.run([sys.executable, GUARD], input=json.dumps(payload), capture_output=True,
                                            text=True, env={**os.environ, 'SESSION_TOOLS_MASK_OUTPUT': '1'}).stdout
with tempfile.TemporaryDirectory() as d:
    key = 'sk_live_' + 'Q7x' * 8
    cf = 'abcDEF123ghiJKL456mnoPQR789stuVWX0'  # no recognisable shape: only known-value masking catches it
    open(os.path.join(d, '.env'), 'w').write(f'STRIPE_KEY={key}\nCF_API={cf}\nDEBUG=true\nPORT=3000\n')
    env = {**os.environ, 'HOME': d, 'SESSION_TOOLS_MASK_OUTPUT': '1'}

    def post(tool, ti, resp):
        r = subprocess.run([sys.executable, MASKER], capture_output=True, text=True, env=env,
                           input=json.dumps({'tool_name': tool, 'tool_input': ti, 'tool_response': resp, 'cwd': d}))
        return json.loads(r.stdout)['hookSpecificOutput']['updatedToolOutput'] if r.stdout.strip() else None

    bash = {'stdout': f'STRIPE_KEY={key}\nCF_API={cf}\nDEBUG=true\nPORT=3000', 'stderr': '', 'interrupted': False, 'isImage': False}
    out = post('Bash', {'command': 'cat .env'}, bash)
    check(out and key not in json.dumps(out) and cf not in json.dumps(out), 'cat .env output not masked')
    check(out and 'DEBUG=true' in out['stdout'] and 'PORT=3000' in out['stdout'] and 'STRIPE_KEY=' in out['stdout'],
          'harmless values or key names lost')
    check(out and set(out) == set(bash), 'Bash output shape changed')
    read = {'type': 'text', 'file': {'filePath': os.path.join(d, '.env'), 'content': bash['stdout'], 'numLines': 4,
                                     'startLine': 1, 'totalLines': 4}}
    out = post('Read', {'file_path': os.path.join(d, '.env')}, read)
    check(out and key not in json.dumps(out) and out['file']['filePath'] == read['file']['filePath'], 'Read not masked')
    # a command the guard knows nothing about prints the untyped token: known-value masking
    out = post('Bash', {'command': './deploy.sh'}, {**bash, 'stdout': f'deploying with token {cf} ok'})
    check(out and cf not in out['stdout'] and 'deploying with token' in out['stdout'], 'known value not masked')
    # ordinary code output is left alone (no assignment masking outside secret sources)
    code = {**bash, 'stdout': 'TIMEOUT = 30\nname = "build_cache"\nresult = compute(x)'}
    check(post('Bash', {'command': 'cat app.py'}, code) is None, 'ordinary output changed')
    check(GUARD_MODE({'tool_name': 'Bash', 'tool_input': {'command': 'cat .env'}}).strip() == '', 'guard denies in mask mode')
print('OK' if not fails else f'{fails} failures'); sys.exit(1 if fails else 0)
