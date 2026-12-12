"""Read-only checks needed before the assessment deployment."""
import concurrent.futures
import datetime
import ipaddress
import json
import urllib.parse
from pathlib import Path
from azure_client import AzureClient, SCOPE

OUT = Path(__file__).resolve().parent / 'evidence'
OUT.mkdir(exist_ok=True)
query = urllib.parse.urlencode({
    '$select': 'id,givenName,surname',
    '$filter': "givenName eq 'Heinz' or surname eq 'Doofenshmirtz'"})
urls = {
    'network-aliases': SCOPE + '/providers/Microsoft.Network?api-version=2021-04-01&$expand=resourceTypes/aliases',
    'service-tags': SCOPE + '/providers/Microsoft.Network/locations/eastus/serviceTags?api-version=2024-05-01',
    'matching-users': 'https://graph.microsoft.com/v1.0/users?' + query,
    'caller': 'https://graph.microsoft.com/v1.0/me?$select=id,givenName,surname',
    'virtual-networks': SCOPE + '/providers/Microsoft.Network/virtualNetworks?api-version=2024-05-01',
}


def fetch(item):
    label, url = item
    client = AzureClient()
    response = client.request('GET', url)
    if label in ('matching-users', 'virtual-networks') and response['status'] == 200:
        data = response['body']
        values = list(data.get('value', []))
        next_link = data.get('@odata.nextLink') or data.get('nextLink')
        while next_link:
            page = client.request('GET', next_link)
            if page['status'] != 200:
                # Preserve lookup failure rather than publish a partial identity list.
                response = page
                break
            values.extend(page['body'].get('value', []))
            next_link = page['body'].get('@odata.nextLink') or page['body'].get('nextLink')
        if response['status'] == 200:
            response['body'] = {'value': values}
    if label == 'network-aliases' and response['status'] == 200:
        response['body'] = {r['resourceType']: [a['name'] for a in r.get('aliases', [])]
                            for r in response['body']['resourceTypes']
                            if r['resourceType'] in ['networkSecurityGroups', 'networkSecurityGroups/securityRules',
                                                          'virtualNetworks', 'localNetworkGateways']}
    if label == 'service-tags' and response['status'] == 200:
        data = response['body']
        ip = ipaddress.ip_address('14.15.16.17')
        matches = []
        for tag in data.get('values', []):
            covers = [p for p in tag['properties'].get('addressPrefixes', [])
                      if ipaddress.ip_network(p).version == ip.version
                      and ip in ipaddress.ip_network(p)]
            if covers:
                matches.append({'name': tag['name'], 'coveringPrefixes': covers})
        response['body'] = {'changeNumber': data.get('changeNumber'), 'tagCount': len(data.get('values', [])),
                            'tagsCoveringProhibitedIp': matches}
    if label == 'virtual-networks' and response['status'] == 200:
        response['body'] = {'value': [{'id': v['id'], 'addressSpace': v['properties'].get('addressSpace')}
                                    for v in response['body'].get('value', [])]}
    response['checkedAtUtc'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    (OUT / (label + '.json')).write_text(json.dumps(response, indent=2) + '\n')
    summary = response['body']
    if label == 'network-aliases' and response['status'] == 200:
        summary = {k: len(v) for k, v in summary.items()}
    print(json.dumps({'check': label, 'status': response['status'], 'result': summary}), flush=True)


with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
    list(pool.map(fetch, urls.items()))
