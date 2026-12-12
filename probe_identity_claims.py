"""Platform probe: which requestContext().identity keys does Azure Policy accept?

Creates (or attempts to create) one temporary definition that references the caller's
name claims. Azure answers HTTP 400 InvalidRequestContextIdentityExpression for
unsupported keys; the response is saved to evidence/identity-probe-definition.json.
Nothing is assigned. Recorded result: givenName/surname and their claim URIs are
rejected; idtyp and the objectidentifier claim are accepted.
"""
import json
from pathlib import Path
from azure_client import AzureClient, SCOPE

OUT = Path(__file__).resolve().parent / 'evidence'
KEYS = ['idtyp', 'http://schemas.microsoft.com/identity/claims/objectidentifier',
        'givenName', 'surname', 'given_name', 'family_name',
        'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname',
        'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname']
probe = {'properties': {
    'displayName': 'Identity-claim probe (temporary)', 'mode': 'All',
    'policyRule': {'if': {'allOf': [{'field': 'type', 'equals': 'Microsoft.Network/networkSecurityGroups'}] + [
        {'value': "[tryGet(requestContext().identity, '" + k + "')]", 'notEquals': '__probe__'} for k in KEYS]},
        'then': {'effect': 'deny'}}}}
response = AzureClient().request(
    'PUT', SCOPE + '/providers/Microsoft.Authorization/policyDefinitions/aryon-identity-probe?api-version=2023-04-01', probe)
(OUT / 'identity-probe-definition.json').write_text(json.dumps(response, indent=2) + '\n')
print(json.dumps({'status': response['status'], 'error': (response.get('body') or {}).get('error', {}).get('code')}))
