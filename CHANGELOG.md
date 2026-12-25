# Changelog

## 0.4.4

- Prompt check (`UserPromptSubmit`, `hooks/check_prompt.py`): a prompt that contains something shaped like
  a secret is blocked before it is sent, and the user is told what kind and how long, never the value.
  Prompts are the one path output masking can't cover: they go to the model as typed. Verified with a real
  session: the model never received it and `history.jsonl` didn't store it; Claude Code still writes the
  blocked prompt into two local transcript records (never sent), which live redaction masks within seconds.
  Placeholders (`<TOKEN>`, `$API_KEY`, `your_api_key`) pass; start a prompt with `!secret-ok` to send it
  anyway. Off with `SESSION_TOOLS_PROMPT_CHECK=0`.

## 0.4.3

- Finer secret-printing CLI rules: `docker inspect -f '{{.State.Status}}'` (a format that doesn't touch
  `Env`/`Config`) and `docker compose config --services|--volumes|--profiles|--images|-q` (names only) are
  no longer flagged; `npm config get` is flagged only for auth settings (`_authToken`, `_auth`, `password`…),
  not `prefix` or `registry`, and `npm config list` (npm already prints `(protected)`) is not.

## 0.4.2

- Output masking scans the project three folder levels deep again (monorepos: `apps/web/.env`), skipping
  `node_modules`, `.venv`, `dist`, `build` and the like: 0.6 s cold from a folder holding many repos, then
  cached for 10 minutes.
- The guard no longer reads the script of `sed` / `awk` as a file name (`sed -i 's/a/b .env/' app.py`).

## 0.4.1

- Output masking was slow: it walked all of `~/.config` and three levels of the project on every tool call
  (about 2 s on a large home). The lists of secret files are now cached for 10 minutes (global and per
  project), the project scan goes two levels deep: about 0.06 s per call, 0.4 s on a cold rescan.
- The guard splits commands on `|`, `;`, `&` only outside quotes, so `grep -E "(a|env|b)"` or
  `awk -F'|'` are no longer read as `env`. `$(...)` and backticks are still checked even inside double
  quotes, except when captured into a variable (`KEY="$(cat api.key)" ./run`), which prints nothing.
  `2>&1` and `&>` are not separators. Replay: 0.71% of past Bash calls flagged, from 1.01%.

## 0.4.0

- **Mask instead of deny.** A new `PostToolUse` hook (`hooks/mask_output.py`) rewrites every tool's output
  through `updatedToolOutput` before Claude sees it, and Claude Code stores that masked version in the
  transcript: the value reaches neither the model nor the disk. Calls the guard used to deny now run, so
  `cat .env` shows `STRIPE_KEY=[REDACTED:32 chars]`, `DEBUG=true`. Replaying 17,799 past Bash calls: 0 denied.
  - Always masked: anything shaped like a secret, and the exact values of secrets this machine holds
    (`.env`/`*.env`/`*.key` files in the project and `~/.config`, secret-named environment variables),
    wherever they show up, so a script or server that echoes an untyped token is covered too.
  - When the call read a secret source, every `KEY=value` is masked too, except harmless values
    (booleans, numbers, plain URLs, short words), so Claude still sees which keys exist.
  - `SESSION_TOOLS_MASK_OUTPUT=0` brings back the 0.3 behaviour (deny).
- The guard now also recognises commands that print secrets without naming a file: `printenv VAR`,
  `echo $…KEY`, `railway variables`, `heroku config`, `gh auth token`, `kubectl … secret`, `docker inspect`,
  `aws configure export-credentials`, `gcloud auth print-access-token`, `stripe config`, `vercel env pull`,
  `op read`, `vault kv get`, `/proc/*/environ` and more.
- `hooks/mask.py`: the masker as a filter (`cmd | mask.py`) and as **envmask** (`mask.py -f .env -- cmd`):
  runs a command with the env file loaded and masks those values in its stdout/stderr, keeping its exit code.
- `SessionStart` hook (`hooks/check_context.py`): masks secrets in the project's memory notes and warns
  about secrets in `CLAUDE.md` files, which are re-sent to the model every session. Off with
  `SESSION_TOOLS_CONTEXT_CHECK=0`.
- `tools/replay_guard.py` replays your past Bash calls through the guard; CI runs the tests on Python 3.10 and 3.13.

## 0.3.1

- Leak ledger and rotation check. Every secret redact.py masks is recorded in
  `~/.cache/session-tools/redact/leaks.jsonl` (mode 600) as a salted fingerprint plus a non-secret hint (the
  variable name, token prefix or `scheme://user@host`), never the value. `redact.py --rotation [ROOT ...]`
  compares those fingerprints with the secrets in use now (`.env`/key/credential files under the roots and
  `~/.config`, and the environment) and lists the leaked ones that are still live, i.e. what to rotate first.

## 0.3.0

- Redaction now covers the other places Claude Code keeps what a session saw, not just the transcripts:
  prompt history (`history.jsonl`), large tool outputs (`projects/*/<session>/tool-results/`), snapshots of
  edited files (`file-history/`, used by rewind), subagent model-call records, memory notes (re-sent to the
  model every session), the paste cache and background jobs. `--all` includes them (`--transcripts-only` to
  skip); the live worker also cleans what its own session wrote there. Claude's own credentials and config
  (`.credentials.json`, `~/.claude.json`, settings) are never touched. Only the secret bytes are rewritten;
  JSON files stay valid and binary files are skipped.
- New patterns: `Authorization: Bearer|token|Basic …` and bare `Bearer …`, `curl -u user:pass`, `mysql -pPASS`,
  Resend (`re_`), Google OAuth client secrets (`GOCSPX-`), SendGrid, Telegram bot tokens, DigitalOcean,
  Supabase, PyPI, `*_KEY=` env names (`APP_KEY`), and unquoted YAML `password:` / `token:` values.
- Fewer false positives: placeholders (`<PASSWORD>`, `${VAR}`, `$TOKEN`, `API_KEY`, `myPassword`), code
  (`token = request.headers.get(…)`), public or lookup keys (`VAPID_PUBLIC_KEY`, `*_LOOKUP_KEY`).

## 0.2.2

- Fixes false positives from 0.2.1, measured by replaying 17,675 past Bash calls (0.83% denied now, against 0.95% in 0.2.0 and 1.9% in 0.2.1):
  - Inline code is denied only when it prints a secret file directly (`print(open('.env').read())`, `node -p`), not when it loads a key into a variable to use it, writes a key file, or only mentions `.env` in a string.
  - Only the interpreter's own code is checked, not the rest of the command (`. app.env; curl … | python3 -c 'import json…'`).
  - `grep -l/-c/-q` and `grep -o '^[A-Z_]+'` (key names only) pass on secret files; a grep pattern such as `"\.env"` is no longer read as a file name.
- Guards `~/.claude/.credentials.json` (Claude's own OAuth token) and gcloud `application_default_credentials.json`.

## 0.2.1

- Secret guard closes bypasses reported after 0.2.0:
  - Inline code (`python -c`, `node -e`, `perl -e`, `php -r`, heredocs fed to an interpreter) that names a secret file, or prints the whole environment (`print(os.environ)`, `console.log(process.env)`).
  - `bash -c` / `sh -c` / `eval` wrapping a blocked command.
  - `$(env)` / `` `printenv` `` command substitutions.
  - Recursive searches that would print lines from secret files: `grep -r`, `rg`/`ag` with hidden or ignored files included, and the `Grep` tool in `content` mode. They are denied only when the searched folder actually holds such files, and still pass with an exclusion (`--exclude='.env*'`, `-g '!.env*'`), a narrower `glob`/`type`/path, or file-list output (`-l`, `files_with_matches`).
- Fewer false positives: heredoc bodies and backticks inside single quotes (a commit message mentioning `env`) are no longer checked as commands.

## 0.2.0

- `redact-transcripts` skill: audits (`--dry-run`) and redacts secrets in `~/.claude/projects/**/*.jsonl`, historical or live. Secrets are masked in place at the same byte length (no temp file, no lost appends, only complete lines, every line re-validated as JSON), base64 blobs are skipped, and per-transcript offsets make later runs incremental (`--full` to rescan).
- `PreToolUse` hook: denies tool calls that would print `.env*`, private keys and credential files, or dump the environment. Off with `SESSION_TOOLS_ALLOW_SECRET_READS=1`.
- Live redaction: `PostToolUse`, `UserPromptSubmit`, `Stop` and `SessionEnd` hooks start a detached, `flock`-guarded worker that masks the running transcript's new bytes. Off with `SESSION_TOOLS_REDACT_LIVE=0`.

## 0.1.0

Initial release.

- `new-session`: starts background Claude Code sessions with Remote Control (`claude --bg --remote-control`) and returns their link.
  - Grants folder trust only under `SESSION_TOOLS_ALLOWED_ROOTS` (default `$HOME`, symlinks resolved), after a review of project-supplied Claude config (settings, hooks, MCP, agents, skills, commands, `CLAUDE.md`) for folders not trusted yet.
  - Writes `~/.claude.json` atomically, keeping its file mode, with a backup.
  - Blocks session chains via `SESSION_TOOLS_DEPTH` / `SESSION_TOOLS_MAX_DEPTH` (default `1`).
  - Uses the user's default permission mode; `--bypass` only on request.
- `session-discovery`: lists past sessions per folder (optionally with subfolders) with the folder `claude --resume` must run from, and probes sessions through an ephemeral fork with no tools, no MCP servers and hooks disabled.
