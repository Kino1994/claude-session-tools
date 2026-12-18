#!/usr/bin/env python3
"""Replay every Bash call from your past sessions through the guard and report how many it flags.

  tools/replay_guard.py [--samples N] [--projects DIR]

In mask mode (default since 0.4) a flagged call still runs and only the values in its output are
masked; in deny mode (SESSION_TOOLS_MASK_OUTPUT=0) it would be denied. Use it after changing the
guard to see false positives on real history. Samples are printed with secrets masked.
"""
import argparse, collections, glob, json, os, sys, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, 'hooks'), os.path.join(ROOT, 'skills', 'redact-transcripts')]
import guard_secrets as g  # noqa: E402
import redact  # noqa: E402

ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument('--samples', type=int, default=3)
ap.add_argument('--projects', default=os.path.expanduser('~/.claude/projects'))
a = ap.parse_args()
g.find_sensitive = lambda root, budget=None: []  # folders may have changed since: judge the command text only


def masked(s):
    for _, v in set(redact.find_secrets(s)):
        s = s.replace(v, '***')
    return s


total, flagged, reasons, samples, t0 = 0, 0, collections.Counter(), collections.defaultdict(list), time.time()
for f in glob.glob(os.path.join(a.projects, '**', '*.jsonl'), recursive=True):
    for line in open(f, errors='ignore'):
        if '"tool_use"' not in line:
            continue
        try:
            o = json.loads(line)
        except ValueError:
            continue
        for b in (o.get('message') or {}).get('content') or []:
            if not isinstance(b, dict) or b.get('type') != 'tool_use' or b.get('name') != 'Bash':
                continue
            cmd = (b.get('input') or {}).get('command') or ''
            total += 1
            r = g.check_bash(cmd, o.get('cwd') or '/')
            if r:
                flagged += 1
                key = r.split('. Its')[0][:100]
                reasons[key] += 1
                if len(samples[key]) < a.samples:
                    samples[key].append(masked(cmd.replace('\n', ' ⏎ '))[:120])
dt = time.time() - t0
print(f'{total} Bash calls replayed in {dt:.0f}s, {flagged} flagged ({100 * flagged / max(total, 1):.2f}%)')
for k, n in reasons.most_common(20):
    print(f'\n[{n}] {k}')
    for s in samples[k]:
        print('    ', s)
