"""Create/update the four policy definitions and assign them to the whole subscription.

Idempotent (PUT). Requires an authenticated Azure CLI session in the stated tenant and
permission to write policyDefinitions and policyAssignments. Does not touch any network
resource. Parameters come from parameters.subscription.json.
"""
import json
from pathlib import Path
from azure_client import AzureClient, SCOPE

ROOT = Path(__file__).resolve().parent
NAMES = ['aryon-deny-inbound-udp', 'aryon-deny-source-ip',
         'aryon-deny-address-space-ip', 'aryon-deny-prohibited-users']
client = AzureClient()
params = json.loads((ROOT / 'parameters.subscription.json').read_text())

# 1. Every alias used must exist in this subscription's Microsoft.Network provider.
providers = client.request('GET', SCOPE + '/providers/Microsoft.Network?api-version=2021-04-01&$expand=resourceTypes/aliases')
if providers['status'] != 200:
    raise SystemExit(json.dumps(providers))
known = {a['name'] for r in providers['body']['resourceTypes'] for a in r.get('aliases', [])}


def fields(value):
    if isinstance(value, dict):
        for k, v in value.items():
            if k == 'field' and isinstance(v, str) and v.startswith('Microsoft.'):
                yield v
            yield from fields(v)
    elif isinstance(value, list):
        for item in value:
            yield from fields(item)


results = []
for name in NAMES:
    body = json.loads((ROOT / 'policies' / (name + '.json')).read_text())
    missing = set(fields(body)) - known
    if missing:
        raise SystemExit(f'{name}: unknown aliases {sorted(missing)}')

    # 2. Definition (create or update).
    def_id = SCOPE + '/providers/Microsoft.Authorization/policyDefinitions/' + name
    r = client.request('PUT', def_id + '?api-version=2023-04-01', body)
    results.append({'definition': name, 'status': r['status']})
    if r['status'] >= 300:
        raise SystemExit(json.dumps(r))

    # 3. Subscription-scope assignment.
    defined = body['properties']['parameters']
    values = {p: {'value': params[p]} for p in defined if p in params}
    assignment = {'properties': {
        'displayName': body['properties']['displayName'], 'policyDefinitionId': def_id,
        'enforcementMode': params.get('enforcementMode', 'Default'), 'parameters': values,
        'nonComplianceMessages': [{'message': body['properties']['description']}],
        'metadata': {'createdFor': 'aryon-assessment-dima'}}}
    r = client.request('PUT', SCOPE + '/providers/Microsoft.Authorization/policyAssignments/'
                       + name + '?api-version=2024-04-01', assignment)
    results.append({'assignment': name, 'scope': 'subscription', 'status': r['status']})
    if r['status'] >= 300:
        raise SystemExit(json.dumps(r))

(ROOT / 'evidence' / 'deploy-subscription.json').write_text(json.dumps(results, indent=2) + '\n')
print(json.dumps(results, indent=1))
print('Next: python3 run_pilot.py setup; wait ~30 min; python3 run_pilot.py archive; python3 run_pilot.py all')
