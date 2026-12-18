# Changelog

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
