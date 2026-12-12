"""Offline integrity checks; no Azure calls. Run after build, deploy, tests and capture."""
import ast
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent
NAMES = {'aryon-deny-inbound-udp', 'aryon-deny-source-ip',
         'aryon-deny-address-space-ip', 'aryon-deny-prohibited-users'}
for path in ROOT.glob('*.py'):
    ast.parse(path.read_text(), filename=str(path))
json_paths = list((ROOT / 'policies').glob('*.json')) + [p for p in (ROOT / 'evidence').rglob('*.json')]
for path in json_paths:
    json.loads(path.read_text())

# Template mirrors the definition files.
template = json.loads((ROOT / 'policies/subscription-deployment.json').read_text())
defs = [r for r in template['resources'] if r['type'].endswith('/policyDefinitions')]
assigns = [r for r in template['resources'] if r['type'].endswith('/policyAssignments')]
assert {r['name'] for r in defs} == {r['name'] for r in assigns} == NAMES


def unescape(v):
    if isinstance(v, str):
        return v[1:] if v.startswith('[[') else v
    if isinstance(v, list):
        return [unescape(i) for i in v]
    if isinstance(v, dict):
        return {k: unescape(i) for k, i in v.items()}
    return v


for r in defs:
    assert unescape(r['properties']) == json.loads((ROOT / 'policies' / (r['name'] + '.json')).read_text())['properties']

# Every recorded case passed with the right evidence.
DEFINITION = {'udp': 'aryon-deny-inbound-udp', 'ip': 'aryon-deny-source-ip', 'addr': 'aryon-deny-address-space-ip',
              'user': 'aryon-deny-prohibited-users', 'user-other': 'aryon-deny-prohibited-users'}
cases = [json.loads(p.read_text()) for p in (ROOT / 'evidence').glob('test-*.json')]
assert cases, 'no test evidence'
present = {c['policy'] for c in cases}
assert {'udp', 'ip', 'addr', 'user', 'user-other'} <= present, f'missing test groups: {sorted({"udp", "ip", "addr", "user", "user-other"} - present)}'
for c in cases:
    resp, text = c['response'], json.dumps(c['response']).lower()
    if c['expected'] == 'allow':
        assert resp['status'] in (200, 201, 202), c['case']
    else:
        assert resp['body']['error']['code'] == 'RequestDisallowedByPolicy', c['case']
        assert DEFINITION[c['policy']] in text, c['case']
        assert 'evaluationerror' not in text and 'invalidpolicyevaluation' not in text, c['case']
    assert c['passed'], c['case']

# Deployed state matches the files and the deliverable.
snap = json.loads((ROOT / 'evidence/submission-snapshot.json').read_text())
assert {d['name'] for d in snap['definitions']} == NAMES and all(d['matchesLocalPolicyRule'] for d in snap['definitions'])
sub = '/subscriptions/' + snap['subscriptionId']
assert len(snap['subscriptionAssignments']) == 4
assert all(a['scope'].lower() == sub.lower() and a['enforcementMode'] == 'Default' for a in snap['subscriptionAssignments'])
assert all(n['nicAttachmentCount'] == n['subnetAttachmentCount'] == 0 for n in snap['testNsgs'])

for path in [*ROOT.glob('*.py'), *ROOT.glob('*.md'), *ROOT.glob('*.txt'), *json_paths]:
    text = path.read_text()
    assert not re.search(r'eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{10,}', text), str(path)
    assert not re.search(r'(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{30,})', text), str(path)
print(f'PASS: {len(cases)} live cases, 4 definitions match Azure, 4 subscription assignments enforced, '
      'template consistent, no credential-shaped strings.')
