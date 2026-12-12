"""Read back the deployed state (no writes) and save evidence/submission-snapshot.json."""
import datetime
import json
from pathlib import Path
from azure_client import AzureClient, SCOPE, TENANT

ROOT = Path(__file__).resolve().parent
RG = SCOPE + '/resourceGroups/aryon-policy-validation'
NAMES = ['aryon-deny-inbound-udp', 'aryon-deny-source-ip',
         'aryon-deny-address-space-ip', 'aryon-deny-prohibited-users']
client = AzureClient()


def get(url):
    r = client.request('GET', url)
    if r['status'] != 200:
        raise RuntimeError(json.dumps(r))
    return r['body']


definitions, sub_assignments = [], []
for name in NAMES:
    def_id = SCOPE + '/providers/Microsoft.Authorization/policyDefinitions/' + name
    live = get(def_id + '?api-version=2023-04-01')['properties']
    local = json.loads((ROOT / 'policies' / (name + '.json')).read_text())['properties']
    definitions.append({'id': def_id, 'name': name, 'mode': live['mode'],
                        'matchesLocalPolicyRule': local['policyRule'] == live['policyRule']
                        and local['parameters'] == live.get('parameters', {})})
    a = get(SCOPE + '/providers/Microsoft.Authorization/policyAssignments/' + name + '?api-version=2024-04-01')
    sub_assignments.append({'id': a['id'], 'scope': a['properties']['scope'],
                            'enforcementMode': a['properties']['enforcementMode'],
                            'parameters': a['properties'].get('parameters', {})})

all_assignments = client.list_all(SCOPE + '/providers/Microsoft.Authorization/policyAssignments?api-version=2024-04-01')
pilots = [{'id': a['id'], 'scope': a['properties']['scope'], 'parameters': a['properties'].get('parameters', {})}
          for a in all_assignments if a['name'].startswith('aryon-test-')]
nsgs = client.list_all(RG + '/providers/Microsoft.Network/networkSecurityGroups?api-version=2024-05-01')
snapshot = {
    'capturedAtUtc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
    'subscriptionId': SCOPE.rsplit('/', 1)[-1], 'tenantId': TENANT,
    'definitions': definitions, 'subscriptionAssignments': sub_assignments, 'pilotAssignments': pilots,
    'testNsgs': [{'name': n['name'],
                  'nicAttachmentCount': len(n['properties'].get('networkInterfaces', [])),
                  'subnetAttachmentCount': len(n['properties'].get('subnets', []))} for n in nsgs]}
(ROOT / 'evidence' / 'submission-snapshot.json').write_text(json.dumps(snapshot, indent=2) + '\n')
print(json.dumps({'definitions': len(definitions),
                  'matching': sum(d['matchesLocalPolicyRule'] for d in definitions),
                  'subscriptionAssignments': len(sub_assignments), 'pilotAssignments': len(pilots),
                  'testNsgs': len(snapshot['testNsgs'])}))
