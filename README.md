# claude-session-tools

[Claude Code](https://claude.com/claude-code) skills for managing sessions, plus hooks that keep secrets out of session transcripts.

| Skill | What it does |
|---|---|
| `new-session` | Starts a background Claude Code session (`claude --bg --remote-control`) in a folder you allow, and returns its Remote Control link. Handy when you're driving one session from your phone and want to open more on the same machine. |
| `session-discovery` | Lists past sessions for a folder (and subfolders), tells you which folder `claude --resume` must run from, and **probes** sessions: asks them a question through an ephemeral, tool-less fork that never modifies the original. |
| `redact-transcripts` | Audits and scrubs secrets (API keys, tokens, `Authorization` headers, passwords, private keys, `.env` values, `user:pass@` URLs) from the transcripts in `~/.claude/projects` and the other places Claude Code keeps what a session saw (prompt history, tool outputs, file snapshots, memory notes), historical or live. Each secret is overwritten in place by a same-length mask, so files keep their size and stay valid JSONL while Claude Code appends to them. |

And hooks, active as soon as the plugin is installed:

| Hook | What it does |
|---|---|
| Output masking (`PostToolUse`) | Rewrites each tool's output before Claude sees it: anything shaped like a secret, and the exact values from your `.env`/key files and secret-named environment variables, become `[REDACTED:n chars]`. When the call read a secret source (`cat .env`, `env`, `railway variables`, `Read` of a key file…), every `KEY=value` is masked except harmless values, so Claude still sees which keys exist. Claude Code saves the masked output in the transcript, so the value never reaches the model or the disk, and nothing has to be denied. |
| Secret guard (`PreToolUse`) | Recognises calls that read secret sources: `.env*` files (not `.env.example`), private keys, `~/.aws/credentials`, `.netrc`, `~/.claude/.credentials.json`; environment dumps (`env`, `printenv`, `echo $API_KEY`); CLIs that print secrets (`railway variables`, `gh auth token`, `kubectl get secret`, `docker inspect`…); inline code and `bash -c` that print them; recursive searches over folders holding them. With masking on it only tells the masker; with `SESSION_TOOLS_MASK_OUTPUT=0` it denies them, as before 0.4. |
| Prompt check (`UserPromptSubmit`) | Blocks a prompt that contains something shaped like a secret before it is sent, and says what was found (kind and length, never the value). Prompts are the one path masking can't cover. Start the prompt with `!secret-ok` to send it anyway. |
| Context check (`SessionStart`) | Masks secrets in the project's memory notes and warns about secrets in `CLAUDE.md` files: both are re-sent to the model every session. |
| Live redaction (`PostToolUse`, `UserPromptSubmit`, `Stop`, `SessionEnd`) | A detached worker masks what was just written to the running session's transcript, prompt history, tool outputs and file snapshots, a couple of seconds after it lands, scanning only new bytes. Backstop for what the other hooks miss, e.g. a prompt sent with `!secret-ok`. |

### envmask

`hooks/mask.py -f .env -- npm run deploy` runs a command with `.env` loaded into its environment and masks those values (and anything secret-shaped) in its stdout and stderr, keeping its exit code. Claude can use the keys without ever seeing them. As a filter: `some-command | hooks/mask.py -f .env`.

## Install

```
/plugin marketplace add Kino1994/claude-session-tools
/plugin install session-tools@claude-session-tools
```

Then just ask, e.g. *"open a session in ~/git/my-repo"* or *"what sessions are there in ~/git and where did they leave off?"*.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `SESSION_TOOLS_ALLOWED_ROOTS` | `$HOME` | Colon-separated folders `new-session` may start sessions under (symlinks are resolved). E.g. `~/git:~/work`. |
| `SESSION_TOOLS_MAX_DEPTH` | `1` | Levels of sessions-started-by-`new-session` allowed. `1` means a spawned session cannot spawn another. |
| `SESSION_TOOLS_MASK_OUTPUT` | `1` | `0` turns output masking off; the guard then denies secret reads instead. |
| `SESSION_TOOLS_ALLOW_SECRET_READS` | unset | `1` turns the `PreToolUse` secret guard off (only matters with masking off). |
| `SESSION_TOOLS_PROMPT_CHECK` | `1` | `0` lets prompts with secrets through (they are still masked on disk afterwards). |
| `SESSION_TOOLS_CONTEXT_CHECK` | `1` | `0` turns the `SessionStart` memory / `CLAUDE.md` check off. |
| `SESSION_TOOLS_REDACT_LIVE` | `1` | `0` turns live transcript redaction off. |

Set them in your shell profile, or in the `env` block of `~/.claude/settings.json`.

## Requirements

- Claude Code with `--bg` and Remote Control support, logged in with a claude.ai account.
- Linux or macOS with `bash` and `python3`.

## Security model

Read this before using `new-session` with `bypassPermissions`.

- **Your claude.ai account becomes the boundary.** A Remote Control session in bypass mode is a permission-free shell on your machine, driven by whoever holds your account. With `new-session`, that person can also open new, persistent sessions. Use 2FA and check `claude agents` now and then.
- **Folder trust is permanent.** `claude --bg` refuses untrusted folders, so `new-session` marks the target as trusted in `~/.claude.json`. Before doing so for a folder that isn't trusted yet, it stops for review if the folder ships `.claude/settings*.json`, `.claude/hooks`, `.mcp.json`, `.claude/agents|skills|commands` or `CLAUDE.md`. After that, later changes (e.g. `git pull`) load without review, as with any trusted folder. Be careful with freshly cloned repos.
- **No chains by default.** A spawned session gets `SESSION_TOOLS_DEPTH` and the script refuses to spawn from it. This stops a prompt-injected session from using the skill to fan out persistent sessions. It is a guardrail, not a sandbox: a session with shell access can still run `claude --bg` itself.
- **Permissions.** New sessions use your default permission mode; `--bypass` is only added when you ask for it.
- **Probes are tool-less.** Replaying an old transcript replays any hostile content it once read. Probes run with `--tools ""`, `--strict-mcp-config` and hooks disabled, so they can only reason over the transcript: no file reads, no network. Their output is still untrusted text.
- **Output masking needs Claude Code's `updatedToolOutput`** (PostToolUse). It covers built-in and MCP tools; secrets you type or paste into a prompt are stopped by the prompt check instead, as long as they have a recognisable shape.
- **Secret guard and redaction are guardrails.** Both are pattern-based: a command the guard doesn't recognise (`python script.py` that prints a key, `cp .env x && cat x`, `source .env && echo $KEY`) gets through, and redaction misses secrets with no recognisable shape. They protect the transcript on disk, not what was already sent to the API: rotate any secret a session saw. Live redaction leaves a secret on disk for a few seconds. Redaction rewrites files in place with no backup; rewinding to a masked file snapshot restores the mask, not the secret.
- **Transcripts contain secrets.** `session-discovery` reads `~/.claude/projects/*/*.jsonl`, which holds everything past sessions saw (pasted keys, `env` output, file contents), and brings it into the current session. Each probe resends the whole conversation to the API.
- **Internal formats.** The skills read files Claude Code does not document (`~/.claude.json`, `~/.claude/projects/*/*.jsonl`). An update could break them. `~/.claude.json` is written atomically, keeping its file mode, with a backup at `~/.claude.json.bak`.

## License

MIT
