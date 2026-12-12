"""Generate the Azure Policy definitions and a subscription deployment template.

Offline only: no network access, no Azure changes. Run with Python 3.
"""
import json
from pathlib import Path

OUT = Path(__file__).resolve().parent / 'policies'
OUT.mkdir(exist_ok=True)
NSG = 'Microsoft.Network/networkSecurityGroups'
CHILD = NSG + '/securityRules'
ARRAY = NSG + '/securityRules[*]'
VNET_PREFIXES = 'Microsoft.Network/virtualNetworks/addressSpace.addressPrefixes[*]'
LNG_PREFIXES = 'Microsoft.Network/localNetworkGateways/localNetworkAddressSpace.addressPrefixes[*]'
BLOCKED_IP = '14.15.16.17'
NOBODY = '00000000-0000-0000-0000-000000000000'


def effect(allowed=('Deny', 'Audit', 'Disabled')):
    return {'effect': {'type': 'String', 'defaultValue': 'Deny', 'allowedValues': list(allowed),
                       'metadata': {'displayName': 'Effect',
                                    'description': 'Deny blocks the request; Audit only records it.'}}}


def condition(field, operator, value):
    return {'field': field, operator: value}


def count(field, where):
    return {'count': {'field': field, 'where': where}, 'greater': 0}


def inbound_allow(prefix, prop):
    return [condition(prefix + prop + 'direction', 'equals', 'Inbound'),
            condition(prefix + prop + 'access', 'equals', 'Allow')]


def both_paths(predicate):
    """A rule arrives either as a child resource or inline in an NSG PUT."""
    return {'anyOf': [
        {'allOf': [condition('type', 'equals', CHILD), predicate(CHILD, '/')]},
        {'allOf': [condition('type', 'equals', NSG), count(ARRAY, predicate(ARRAY, '.'))]}
    ]}


def udp(prefix, prop):
    return {'allOf': inbound_allow(prefix, prop) + [
        condition(prefix + prop + 'protocol', 'in', ['Udp', '*'])]}


def contains_blocked_ip(expr):
    """True when an IPv4 literal/CIDR covers BLOCKED_IP.

    if() sits INSIDE ipRangeContains(): tags, IPv6 and empty values are replaced by
    a harmless IPv4 singleton, so evaluation never errors (an error = implicit deny)
    and nothing depends on allOf/anyOf short-circuit behaviour.
    """
    safe = ("if(and(not(empty({0})), contains({0}, '.'), "
            "contains('0123456789', substring(concat({0}, ' '), 0, 1)), "
            "not(contains({0}, ':'))), {0}, '0.0.0.0/32')").format(expr)
    return {'value': "[ipRangeContains(" + safe + ", '" + BLOCKED_IP + "')]", 'equals': True}


def source_match(expr):
    return {'anyOf': [
        {'value': '[' + expr + ']', 'equals': '*'},
        {'value': '[' + expr + ']', 'in': "[parameters('blockedSourceTags')]"},
        contains_blocked_ip(expr)]}


def source_ip(prefix, prop):
    singular = prefix + prop + 'sourceAddressPrefix'
    plural = prefix + prop + 'sourceAddressPrefixes[*]'
    # Inside the outer count, current() yields the scalar of the rule being evaluated.
    singular_expr = ("current('" if prefix == ARRAY else "field('") + singular + "')"
    return {'allOf': inbound_allow(prefix, prop) + [{'anyOf': [
        source_match("coalesce(" + singular_expr + ", '')"),
        count(plural, source_match("current('" + plural + "')"))]}]}


def definition(name, description, predicate, parameters):
    return {'properties': {
        'displayName': name, 'description': description, 'policyType': 'Custom',
        'mode': 'All', 'metadata': {'category': 'Network', 'version': '1.0.0'},
        'parameters': parameters,
        'policyRule': {'if': predicate, 'then': {'effect': "[parameters('effect')]"}}}}


definitions = {
    'aryon-deny-inbound-udp': definition(
        'Deny inbound UDP allow rules',
        'Denies NSG security rules (child resource or inline in an NSG) that Allow Inbound '
        'traffic with protocol UDP or Any (*). Everything else is allowed.',
        both_paths(udp), effect()),

    'aryon-deny-source-ip': definition(
        'Deny inbound allow rules whose source covers 14.15.16.17',
        'Denies Inbound Allow NSG rules whose source contains 14.15.16.17: the literal, any CIDR '
        'covering it, the same inside sourceAddressPrefixes[], the wildcard, or a listed tag '
        '(default: Internet). Companion policy aryon-deny-address-space-ip closes the '
        'VirtualNetwork-tag / ASG path.',
        both_paths(source_ip), {**effect(), 'blockedSourceTags': {
            'type': 'Array', 'defaultValue': ['Internet'],
            'metadata': {'displayName': 'Source tags that include 14.15.16.17',
                         'description': 'Internet always includes public IPs. Add a service tag only '
                                        'if current service-tag data shows it covers the IP.'}}}),

    'aryon-deny-address-space-ip': definition(
        'Deny address spaces containing 14.15.16.17',
        'Companion to aryon-deny-source-ip. The VirtualNetwork tag and source ASGs resolve to '
        'VNet and on-premises address space. Denying VNets and local network gateways whose '
        'space covers 14.15.16.17 keeps the IP out of those tags without banning them.',
        {'anyOf': [
            {'allOf': [condition('type', 'equals', 'Microsoft.Network/virtualNetworks'),
                       count(VNET_PREFIXES, contains_blocked_ip("current('" + VNET_PREFIXES + "')"))]},
            {'allOf': [condition('type', 'equals', 'Microsoft.Network/localNetworkGateways'),
                       count(LNG_PREFIXES, contains_blocked_ip("current('" + LNG_PREFIXES + "')"))]}]},
        effect()),

    'aryon-deny-prohibited-users': definition(
        'Deny security rule writes by Heinz / Doofenshmirtz (object-ID list)',
        'requestContext().identity exposes the caller object ID but not givenName/surname '
        '(Azure rejects those keys). Users with givenName Heinz OR surname Doofenshmirtz are '
        'resolved in Entra ID and their object IDs passed here.',
        {'allOf': [
            {'value': "[tryGet(requestContext().identity, "
                      "'http://schemas.microsoft.com/identity/claims/objectidentifier')]",
             'in': "[parameters('blockedUserObjectIds')]"},
            {'anyOf': [condition('type', 'equals', CHILD),
                       {'allOf': [condition('type', 'equals', NSG),
                                  {'count': {'field': ARRAY}, 'greater': 0}]}]}]},
        {**effect(('Deny', 'Disabled')), 'blockedUserObjectIds': {
            'type': 'Array', 'defaultValue': [NOBODY],
            'metadata': {'displayName': 'Object IDs of users named Heinz / Doofenshmirtz',
                         'description': "Graph: users?$filter=givenName eq 'Heinz' or "
                                        "surname eq 'Doofenshmirtz'. Refresh on directory changes."}}}),
}

# Subscription template: only parameters without a policy default need input.
template = {
    '$schema': 'https://schema.management.azure.com/schemas/2018-05-01/subscriptionDeploymentTemplate.json#',
    'contentVersion': '1.0.0.0',
    'parameters': {
        'blockedSourceTags': {'type': 'array', 'defaultValue': ['Internet']},
        'blockedUserObjectIds': {'type': 'array', 'defaultValue': [NOBODY]},
        'enforcementMode': {'type': 'string', 'defaultValue': 'Default',
                            'allowedValues': ['Default', 'DoNotEnforce']}},
    'resources': []}


def arm_literal(value):
    """Escape policy expressions so ARM passes them to Policy unevaluated."""
    if isinstance(value, str):
        return '[' + value if value.startswith('[') else value
    if isinstance(value, list):
        return [arm_literal(item) for item in value]
    if isinstance(value, dict):
        return {key: arm_literal(item) for key, item in value.items()}
    return value


for name, body in definitions.items():
    (OUT / (name + '.json')).write_text(json.dumps(body, indent=2) + '\n')
    def_id = "[subscriptionResourceId('Microsoft.Authorization/policyDefinitions', '" + name + "')]"
    template['resources'].append({'type': 'Microsoft.Authorization/policyDefinitions',
                                  'apiVersion': '2023-04-01', 'name': name, **arm_literal(body)})
    template['resources'].append({
        'type': 'Microsoft.Authorization/policyAssignments', 'apiVersion': '2024-04-01', 'name': name,
        'dependsOn': [def_id],
        'properties': {
            'displayName': body['properties']['displayName'], 'policyDefinitionId': def_id,
            'enforcementMode': "[parameters('enforcementMode')]",
            'parameters': {p: {'value': "[parameters('" + p + "')]"}
                           for p in body['properties']['parameters'] if p in template['parameters']}}})
(OUT / 'subscription-deployment.json').write_text(json.dumps(template, indent=2) + '\n')
print(f'Generated {len(definitions)} definitions and a template with {len(definitions)} subscription assignments.')
