"""Repeatable live tests in an isolated resource group. Never attaches NSGs to NICs/subnets.

Operations:
  setup         recreate empty test NSGs and the pilot (fixture) assignments
  archive       move previous test evidence to evidence/archive/<timestamp>/
  all|udp|ip|addr|user   run test cases
  retry-failed  repeat only failed cases
  formats       provider input-validation checks on the baseline NSG (no policy involved)
"""
import argparse
import datetime
import json
import shutil
import time
from pathlib import Path
from azure_client import AzureClient, SCOPE

ROOT = Path(__file__).resolve().parent
OUT = ROOT / 'evidence'
RG = SCOPE + '/resourceGroups/aryon-policy-validation'
NETWORK_API = '2024-05-01'
TAGS = {'createdFor': 'aryon-assessment-dima'}
NOBODY = '00000000-0000-0000-0000-000000000000'
# Which definition must appear in a RequestDisallowedByPolicy response for each policy label.
DEFINITION = {'udp': 'aryon-deny-inbound-udp', 'ip': 'aryon-deny-source-ip',
              'addr': 'aryon-deny-address-space-ip', 'user': 'aryon-deny-prohibited-users',
              'user-other': 'aryon-deny-prohibited-users'}
client = AzureClient()


def nsg(name):
    return RG + '/providers/Microsoft.Network/networkSecurityGroups/' + name


def put_nsg(name, rules):
    return client.request('PUT', nsg(name) + '?api-version=' + NETWORK_API, {
        'location': 'eastus', 'tags': TAGS, 'properties': {'securityRules': rules}})


def wait_ready(url):
    for _ in range(90):
        response = client.request('GET', url + '?api-version=' + NETWORK_API)
        state = (response.get('body') or {}).get('properties', {}).get('provisioningState')
        if state == 'Succeeded':
            return
        if response['status'] >= 400 or state == 'Failed':
            raise RuntimeError(json.dumps(response))
        time.sleep(2)
    raise TimeoutError('Provisioning did not complete: ' + url)


def rule(name, protocol='Tcp', direction='Inbound', access='Allow', source='10.0.0.1/32', priority=1000):
    props = {'protocol': protocol, 'direction': direction, 'access': access,
             'priority': priority, 'sourcePortRange': '*', 'destinationPortRange': '443',
             'destinationAddressPrefix': '*'}
    props['sourceAddressPrefixes' if isinstance(source, list) else 'sourceAddressPrefix'] = source
    return {'name': name, 'properties': props}


def save(label, result):
    result['observedAtUtc'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    path = OUT / (label + '.json')
    if path.exists():
        history = OUT / 'history'
        history.mkdir(exist_ok=True)
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
        (history / (label + '-' + stamp + '.json')).write_text(path.read_text())
    path.write_text(json.dumps(result, indent=2) + '\n')


def setup():
    """Pilot assignments exist IN ADDITION to the subscription assignments (deploy.py).

    udp/ip/addr pilots mirror the subscription parameters, so a test proves the
    definition even before subscription assignments propagate. The user policy is
    exercised with two fixtures: the caller's own ID (must deny) and an ID that
    matches nobody (must allow).
    """
    caller = json.loads((OUT / 'caller.json').read_text())['body']['id']
    pilots = {
        'udp': ('aryon-deny-inbound-udp', {}, nsg('test-udp')),
        'ip': ('aryon-deny-source-ip', {'blockedSourceTags': {'value': ['Internet']}}, nsg('test-ip')),
        'addr': ('aryon-deny-address-space-ip', {}, RG),
        'user': ('aryon-deny-prohibited-users', {'blockedUserObjectIds': {'value': [caller]}}, nsg('test-user')),
        'user-other': ('aryon-deny-prohibited-users', {'blockedUserObjectIds': {'value': [NOBODY]}},
                       nsg('test-user-other')),
    }
    for label in ['baseline', 'udp', 'ip', 'user', 'user-other']:
        response = put_nsg('test-' + label, [])
        save('pilot-nsg-' + label, response)
        print(json.dumps({'operation': 'pilot-nsg-' + label, 'status': response['status']}), flush=True)
        if response['status'] >= 300:
            raise RuntimeError(json.dumps(response))
        wait_ready(nsg('test-' + label))
    for label, (definition, params, scope) in pilots.items():
        path = scope + '/providers/Microsoft.Authorization/policyAssignments/aryon-test-' + label
        response = client.request('PUT', path + '?api-version=2024-04-01', {'properties': {
            'displayName': 'Isolated pilot: ' + label,
            'policyDefinitionId': SCOPE + '/providers/Microsoft.Authorization/policyDefinitions/' + definition,
            'parameters': params, 'enforcementMode': 'Default', 'metadata': TAGS}})
        save('pilot-assignment-' + label, response)
        print(json.dumps({'operation': 'pilot-assignment-' + label, 'status': response['status']}), flush=True)
        if response['status'] >= 300:
            raise RuntimeError(json.dumps(response))
    print('Wait ~30 minutes for assignments to take effect before running tests.', flush=True)


def archive():
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    target = OUT / 'archive' / stamp
    moved = []
    for path in list(OUT.glob('test-*.json')) + list(OUT.glob('pilot-summary-*.json')) + [OUT / 'history']:
        if path.exists():
            target.mkdir(parents=True, exist_ok=True)
            shutil.move(str(path), str(target / path.name))
            moved.append(path.name)
    print(json.dumps({'archivedTo': str(target.relative_to(ROOT)), 'items': len(moved)}))


def judge(policy, expected, response):
    text = json.dumps(response).lower()
    denied = (response.get('body') or {}).get('error', {}).get('code') == 'RequestDisallowedByPolicy'
    if expected == 'allow':
        return response['status'] in (200, 201, 202)
    return (denied and DEFINITION[policy] in text
            and 'evaluationerror' not in text and 'invalidpolicyevaluation' not in text)


def record(label, policy, path, expected, url, request_body, response):
    result = {'case': label, 'policy': policy, 'path': path, 'url': url, 'expected': expected,
              'passed': judge(policy, expected, response), 'request': request_body, 'response': response}
    save('test-' + label, result)
    print(json.dumps({'case': label, 'expected': expected, 'status': response['status'],
                      'passed': result['passed']}), flush=True)
    return result


def nsg_case(label, policy, expected, rules, inline=False, target=None):
    target = nsg(target or 'test-' + policy)
    if inline:
        body = {'location': 'eastus', 'tags': TAGS, 'properties': {'securityRules': rules}}
        url = target
    else:
        body = {'properties': rules[0]['properties']}
        url = target + '/securityRules/' + rules[0]['name']
    response = client.request('PUT', url + '?api-version=' + NETWORK_API, body)
    if response['status'] in (200, 201, 202):
        wait_ready(target)
    return record(label, policy, 'inline' if inline else 'child', expected, url, body, response)


def resource_case(label, policy, expected, kind, name, properties):
    url = RG + '/providers/Microsoft.Network/' + kind + '/' + name
    body = {'location': 'eastus', 'tags': TAGS, 'properties': properties}
    response = client.request('PUT', url + '?api-version=' + NETWORK_API, body)
    if response['status'] in (200, 201, 202):
        wait_ready(url)
    return record(label, policy, kind, expected, url, body, response)


def vnet(prefixes):
    return {'addressSpace': {'addressPrefixes': prefixes}}


def lng(prefixes):
    return {'gatewayIpAddress': '203.0.113.10', 'localNetworkAddressSpace': {'addressPrefixes': prefixes}}


def tests(which):
    results = []
    if which in ('all', 'udp'):
        for label, protocol, direction, access, expected in [
            ('udp-inbound', 'Udp', 'Inbound', 'Allow', 'deny'),
            ('udp-any-protocol', '*', 'Inbound', 'Allow', 'deny'),
            ('udp-outbound', 'Udp', 'Outbound', 'Allow', 'allow'),
            ('udp-deny-rule', 'Udp', 'Inbound', 'Deny', 'allow'),
            ('udp-tcp', 'Tcp', 'Inbound', 'Allow', 'allow'),
            ('udp-icmp', 'Icmp', 'Inbound', 'Allow', 'allow'),
        ]:
            results.append(nsg_case(label, 'udp', expected, [rule('child', protocol, direction, access)]))
        results += [
            nsg_case('udp-inline-forbidden', 'udp', 'deny', [rule('inline', protocol='Udp')], True),
            nsg_case('udp-inline-wildcard', 'udp', 'deny', [rule('inline', protocol='*')], True),
            nsg_case('udp-inline-correlated', 'udp', 'allow',
                     [rule('in-tcp'), rule('out-udp', protocol='Udp', direction='Outbound', priority=1100)], True),
        ]
    if which in ('all', 'ip'):
        for label, source, expected in [
            ('exact', '14.15.16.17', 'deny'), ('host-cidr', '14.15.16.17/32', 'deny'),
            ('subnet', '14.15.16.0/24', 'deny'), ('wide-cidr', '14.0.0.0/8', 'deny'),
            ('all-v4', '0.0.0.0/0', 'deny'), ('wildcard', '*', 'deny'),
            ('pair-cidr', '14.15.16.16/31', 'deny'), ('other-pair', '14.15.16.18/31', 'allow'),
            ('augmented-bad', ['10.0.0.1/32', '14.15.16.17/32'], 'deny'),
            ('augmented-good', ['10.0.0.1/32', '14.15.16.18/32'], 'allow'),
            ('other-ip', '14.15.16.18/32', 'allow'), ('private-ip', '10.0.0.1/32', 'allow'),
            ('ipv6', '2001:db8::/64', 'allow'), ('internet', 'Internet', 'deny'),
            ('vnet-tag', 'VirtualNetwork', 'allow'),
            ('regional-tag', 'AzureCloud.eastus', 'allow'), ('load-balancer', 'AzureLoadBalancer', 'allow'),
        ]:
            results.append(nsg_case('ip-' + label, 'ip', expected, [rule('child', source=source)]))
        results += [
            nsg_case('ip-outbound', 'ip', 'allow', [rule('child', source='14.15.16.17', direction='Outbound')]),
            nsg_case('ip-deny-rule', 'ip', 'allow', [rule('child', source='14.15.16.17', access='Deny')]),
            nsg_case('ip-inline-exact', 'ip', 'deny', [rule('inline', source='14.15.16.17')], True),
            nsg_case('ip-inline-array', 'ip', 'deny', [rule('inline', source=['10.0.0.1/32', '14.15.16.0/24'])], True),
            nsg_case('ip-inline-tags-ipv6', 'ip', 'allow',
                     [rule('in-v6', source='2001:db8::/64'),
                      rule('in-region', source='AzureCloud.eastus', priority=1100),
                      rule('in-vnet', source='VirtualNetwork', priority=1200)], True),
            nsg_case('ip-inline-correlated', 'ip', 'allow',
                     [rule('in-safe'), rule('out-target', source='14.15.16.17', direction='Outbound', priority=1100)], True),
        ]
    if which in ('all', 'addr'):
        results += [
            resource_case('addr-vnet-bad', 'addr', 'deny', 'virtualNetworks', 'test-vnet-bad', vnet(['14.15.0.0/16'])),
            resource_case('addr-vnet-mixed', 'addr', 'deny', 'virtualNetworks', 'test-vnet-mixed',
                          vnet(['10.61.0.0/16', '14.15.16.0/24'])),
            resource_case('addr-vnet-safe', 'addr', 'allow', 'virtualNetworks', 'test-vnet-safe', vnet(['10.60.0.0/16'])),
            resource_case('addr-lng-bad', 'addr', 'deny', 'localNetworkGateways', 'test-lng-bad', lng(['14.15.16.0/24'])),
            resource_case('addr-lng-safe', 'addr', 'allow', 'localNetworkGateways', 'test-lng-safe', lng(['192.168.50.0/24'])),
        ]
    if which in ('all', 'user'):
        results += [
            nsg_case('user-child-blocked-id', 'user', 'deny', [rule('child', access='Deny')]),
            nsg_case('user-inline-blocked-id', 'user', 'deny', [rule('inline')], True),
            nsg_case('user-child-other-id', 'user-other', 'allow', [rule('child', access='Deny')]),
            nsg_case('user-inline-other-id', 'user-other', 'allow', [rule('inline')], True),
        ]
    summary = {'total': len(results), 'passed': sum(r['passed'] for r in results),
               'failedCases': [r['case'] for r in results if not r['passed']]}
    save('pilot-summary-' + which, summary)
    print(json.dumps(summary), flush=True)
    if summary['failedCases']:
        raise SystemExit(1)


def retry_failed():
    for path in sorted(OUT.glob('test-*.json')):
        old = json.loads(path.read_text())
        if old['passed']:
            continue
        response = client.request('PUT', old['url'] + '?api-version=' + NETWORK_API, old['request'])
        if response['status'] in (200, 201, 202):
            wait_ready(old['url'] if old['path'] not in ('child',) else old['url'].rsplit('/securityRules/', 1)[0])
        result = record(old['case'], old['policy'], old['path'], old['expected'], old['url'], old['request'], response)
        if not result['passed']:
            raise SystemExit(1)


def baseline_formats():
    for label, value in [
        ('numeric-udp-protocol', rule('baseline', protocol='17')),
        ('source-ip-range', rule('baseline', source='14.15.16.1-14.15.16.30')),
    ]:
        response = client.request('PUT', nsg('test-baseline') + '/securityRules/baseline?api-version=' + NETWORK_API,
                                  {'properties': value['properties']})
        save('format-' + label, {'request': value, 'response': response})
        print(json.dumps({'format': label, 'status': response['status'],
                          'error': (response.get('body') or {}).get('error')}), flush=True)
        if response['status'] in (200, 201, 202):
            wait_ready(nsg('test-baseline'))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('operation', choices=['setup', 'archive', 'all', 'udp', 'ip', 'addr', 'user',
                                              'retry-failed', 'formats'])
    args = parser.parse_args()
    {'setup': setup, 'archive': archive, 'retry-failed': retry_failed,
     'formats': baseline_formats}.get(args.operation, lambda: tests(args.operation))()
