---
name: redact-transcripts
description: Scan and scrub secrets (API keys, tokens, passwords, private keys, .env values, credentials in URLs) from Claude Code session transcripts in ~/.claude/projects and the other files where Claude Code keeps what a session saw (prompt history, tool outputs, file snapshots, memory notes). Use when the user asks to clean, redact or audit secrets in past sessions/transcripts, worries that a session saw a .env or key, or asks what the session-tools secret guard does.
---

# Redact transcripts

Claude Code keeps every session as JSONL under `~/.claude/projects/`. Anything a tool printed (a `cat .env`, `env` output, a pasted key) stays there in plain text, on disk, outside the repo's `.gitignore`. Copies also land in `~/.claude/history.jsonl` (your prompts), `tool-results/` (large outputs), `file-history/` (snapshots of edited files, used by rewind) and memory notes, which are re-sent to the model every session. `--all` covers all of them; `--transcripts-only` limits it to the transcripts. Claude's own credentials and settings are never touched.

Script: `${CLAUDE_SKILL_DIR}/redact.py`

1. **Audit first**: `${CLAUDE_SKILL_DIR}/redact.py --all --dry-run` (or pass specific `.jsonl` files). It prints, per transcript, how many matches of each kind it found. It never prints the secret values. Large histories take minutes: run it in the background.
2. **Redact** after the user confirms: same command without `--dry-run`. Each secret is overwritten in place by a mask of the same byte length (`[REDACTED:<kind>]****` or `****`), so files keep their size and inode and stay valid JSONL. It is safe on live transcripts, the current one included: appends that land meanwhile are not lost, and a line still being written is left for the next pass. There is no backup (it would keep the secret), a resumed session sees the masks, and rewinding to a masked file snapshot restores the mask.
   - Progress is saved per transcript in `~/.cache/session-tools/redact/`, so a second run only scans new bytes. `--full` rescans from the start (e.g. after the patterns change).
3. **Remind the user** that redaction is at rest only. Anything already sent to the API went there, and any secret that appeared in a transcript should be **rotated**.
4. **Which to rotate first**: `${CLAUDE_SKILL_DIR}/redact.py --rotation [ROOT ...]` (default roots `~/git ~/code ~/projects ~/work ~/src`). Every masked secret is kept as a salted fingerprint with a hint (variable name, token prefix, `user@host`), never its value; this lists the leaked ones still present in `.env`/key files or the environment. Secrets masked before 0.3.1 have no fingerprint.

Never read the transcripts yourself to look for secrets, and never echo a value found: that would copy it into this session's transcript.

## What the plugin also does automatically

- Output masking (`PostToolUse`, `hooks/mask_output.py`): every tool's output is rewritten before you see it; secret-shaped strings and the exact values from `.env`/key files and secret-named env vars become `[REDACTED:n chars]`, and after a read of a secret source every `KEY=value` is masked except harmless values. The masked version is what the transcript stores. So `cat .env` is fine: you see key names and harmless values. Never try to work around a mask; if you need a key, use it without printing it (`hooks/mask.py -f .env -- <command>` runs a command with the file loaded and masks its output).
- `PreToolUse` guard (`hooks/guard_secrets.py`): recognises secret reads (files, `env`, `printenv`, `echo $API_KEY`, `railway variables`, `gh auth token`, inline code…). With masking on it denies nothing; with `SESSION_TOOLS_MASK_OUTPUT=0` it denies them.
- Prompt check (`UserPromptSubmit`): a prompt with a secret is blocked before it is sent. If the user's prompt was blocked, help them put the value in an env file and refer to it by name; never ask them to paste it, and mention `!secret-ok` only if they say it is not a secret.
- `SessionStart` check: masks secrets in memory notes, warns about secrets in `CLAUDE.md`.
- Live redaction: `PostToolUse`, `UserPromptSubmit`, `Stop` and `SessionEnd` hooks start a detached worker (one per transcript, via `flock`) that masks the new bytes of the running session's transcript, prompt history, tool outputs and file snapshots. Disable with `SESSION_TOOLS_REDACT_LIVE=0`.

All of it is pattern- and value-based: guardrails, not guarantees.
