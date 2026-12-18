#!/usr/bin/env python3
"""UserPromptSubmit hook: stop a prompt that contains a secret before it is sent.

Anything typed or pasted into a prompt goes to the model (and the provider's API) as is, and output
masking can't touch it: it never passes through a tool. So a prompt with something shaped like a
secret (API key, token, Bearer header, user:pass@ URL, private key, KEY=value) is blocked and the user
is told what was found, never the value. Placeholders (<TOKEN>, $API_KEY, your_api_key) pass.

To send it anyway, start the prompt with `!secret-ok` (the marker is the user's explicit choice; the
prompt then goes out unchanged). Off with SESSION_TOOLS_PROMPT_CHECK=0.
"""
import json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), 'skills', 'redact-transcripts'))
from redact import find_secrets  # noqa: E402

OVERRIDE = '!secret-ok'


def main():
    if os.environ.get('SESSION_TOOLS_PROMPT_CHECK', '1') == '0':
        return 0
    try:
        prompt = json.load(sys.stdin).get('prompt') or ''
    except Exception:
        return 0
    if prompt.lstrip().startswith(OVERRIDE):
        return 0
    found = sorted({(k, len(v)) for k, v in find_secrets(prompt)})
    if not found:
        return 0
    what = ', '.join(f'{k} ({n} chars)' for k, n in found[:5]) + (' …' if len(found) > 5 else '')
    reason = (f'Not sent: your prompt seems to contain a secret: {what}. Prompts go to the model as typed, '
              f'and nothing can mask them on the way. Put the value in a .env file (or export it) and refer to '
              f'it by name, e.g. "use $STRIPE_KEY". If it is not a secret or you want to send it anyway, '
              f'start the prompt with {OVERRIDE}. (session-tools; off with SESSION_TOOLS_PROMPT_CHECK=0)')
    print(json.dumps({'decision': 'block', 'reason': reason}))
    return 0


if __name__ == '__main__':
    sys.exit(main())
