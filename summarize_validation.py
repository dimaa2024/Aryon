"""Build VALIDATION.md and evidence/validation-summary.json from saved responses (no Azure calls)."""
import datetime
import json
from collections import Counter
from pathlib import Path
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parent
OUT = ROOT / 'evidence'
cases = [json.loads(p.read_text()) for p in sorted(OUT.glob('test-*.json'))]
if not cases:
    raise SystemExit('No recorded test cases; run run_pilot.py all first')
history = [json.loads(p.read_text()) for p in sorted((OUT / 'history').glob('test-*.json'))]
group = {'user-other': 'user'}
counts = Counter(group.get(c['policy'], c['policy']) for c in cases)
labels = {'udp': 'UDP', 'ip': 'Source IP', 'addr': 'Address space', 'user': 'Caller (listed ID)',
          'user-other': 'Caller (other ID)'}
summary = {
    'generatedAtUtc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
    'results': {'total': len(cases), 'passed': sum(c['passed'] for c in cases),
                'failedCases': [c['case'] for c in cases if not c['passed']], 'byPolicy': dict(counts)},
    'retriedCases': sorted({h['case'] for h in history if not h['passed']}),
}
(OUT / 'validation-summary.json').write_text(json.dumps(summary, indent=2) + '\n')

r = summary['results']
lines = ['# Validation results', '',
         f"**{r['passed']}/{r['total']} live scenarios behaved as expected** "
         f"({counts['udp']} UDP, {counts['ip']} source IP, {counts['addr']} address space, "
         f"{counts['user']} caller identity).", '',
         'Each case is a real ARM request in resource group `aryon-policy-validation`. A deny counts only '
         'if Azure returned `RequestDisallowedByPolicy` naming the expected definition, with no '
         'evaluation error.', '']
if summary['retriedCases']:
    lines += ['Cases that passed only on retry (earlier attempts in `evidence/history`): '
              + ', '.join(f'`{c}`' for c in summary['retriedCases']) + '.', '']
lines += ['| Case | Policy | Path | Expected | HTTP | Result | Time (Asia/Jerusalem) |',
          '| --- | --- | --- | --- | --- | --- | --- |']
for c in cases:
    t = datetime.datetime.fromisoformat(c['observedAtUtc']).astimezone(ZoneInfo('Asia/Jerusalem'))
    lines.append(f"| [`{c['case']}`](evidence/test-{c['case']}.json) | {labels[c['policy']]} | {c['path']} | "
                 f"{c['expected']} | {c['response']['status']} | {'PASS' if c['passed'] else 'FAIL'} | {t:%H:%M:%S} |")
lines += ['', '## Platform facts recorded', '',
          '- `requestContext().identity` rejects givenName/surname keys: HTTP 400 '
          '`InvalidRequestContextIdentityExpression` ([response](evidence/identity-probe-definition.json)).',
          '- Graph user search in this tenant: HTTP 403 `Authorization_RequestDenied` '
          '([response](evidence/matching-users.json)).',
          '- No Azure service tag covers 14.15.16.17 at the time of the check '
          '([snapshot](evidence/service-tags.json)).']
for name in ['numeric-udp-protocol', 'source-ip-range']:
    p = OUT / ('format-' + name + '.json')
    if p.exists():
        d = json.loads(p.read_text())
        lines.append(f"- NSG API rejects `{name}` input itself (HTTP {d['response']['status']} "
                     f"`{d['response']['body'].get('error', {}).get('code', '')}`), so no policy branch is needed "
                     f"([response](evidence/format-{name}.json)).")
(ROOT / 'VALIDATION.md').write_text('\n'.join(lines) + '\n')
print(json.dumps(r))
