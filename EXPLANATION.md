# How the policies work

## 0. Shared structure

An NSG security rule can reach ARM in two ways:

```
A) PUT .../networkSecurityGroups/{nsg}/securityRules/{rule}
   type  = Microsoft.Network/networkSecurityGroups/securityRules
   alias = Microsoft.Network/networkSecurityGroups/securityRules/<property>

B) PUT .../networkSecurityGroups/{nsg}        (rules inline in the body)
   type  = Microsoft.Network/networkSecurityGroups
   alias = Microsoft.Network/networkSecurityGroups/securityRules[*].<property>
```

The portal, CLI and Terraform `azurerm_network_security_rule` use path A. ARM/Bicep inline rules and Terraform
`security_rule {}` blocks use path B. A policy that checks only one path can be bypassed through the other.
Each rule is therefore written as:

```
DENY if  (type == securityRules AND P(rule))
     OR  (type == NSG AND count(securityRules[*] where P(rule)) > 0)
```

`count ... where` evaluates all conditions inside `P` against **one** array element. Separate `[*]` conditions
would combine properties from different rules. For example, an outbound UDP rule plus an inbound TCP rule would be
wrongly denied. Tests `*-inline-correlated` prove this is avoided.

`mode: All` is needed because child rules are not taggable or located resources. Every definition has an `effect`
parameter: Deny by default; Audit is available for a dry run.

## 1. Inbound UDP

```
P(rule) = direction == Inbound
      AND access    == Allow
      AND protocol  in [Udp, *]
```

| Input | Result | Why |
|---|---|---|
| Inbound Allow Udp | deny | direct |
| Inbound Allow `*` | deny | Any includes UDP: the indirect path |
| Outbound Allow Udp | allow | not inbound |
| Inbound **Deny** Udp | allow | it restricts traffic, it does not permit it |
| Tcp / Icmp / Esp / Ah | allow | not UDP |
| protocol `17` | rejected by the NSG API itself | no policy branch needed |

Ports and addresses do not matter. If the policy restricted UDP only on some ports, the other ports would be a bypass.

## 2. Source 14.15.16.17

```
P(rule) = direction == Inbound AND access == Allow
      AND ( match(sourceAddressPrefix)
            OR count(sourceAddressPrefixes[*] where match(current)) > 0 )

match(p) = p == '*'
        OR p in blockedSourceTags                  (default ['Internet'])
        OR ipRangeContains(guard(p), '14.15.16.17')

guard(p) = p looks like IPv4 (non-empty, first char a digit, contains '.', no ':')
           ? p : '0.0.0.0/32'
```

The check asks **does the source range contain the IP**, not whether the strings are equal. So `14.15.16.0/24`,
`14.0.0.0/8`, `14.15.16.16/31` and `0.0.0.0/0` are all denied, while `14.15.16.18/31` is allowed.

**Why `guard` sits inside `ipRangeContains`:** calling `ipRangeContains` on a service tag (`AzureCloud.eastus`) or an
IPv6 prefix raises an error. A policy evaluation error is an **implicit deny**, which would block legitimate rules.
`if()` substitutes a harmless address before the call. This also avoids relying on whether `allOf` / `anyOf`
short-circuit. Tests `ip-regional-tag`, `ip-ipv6` and `ip-inline-tags-ipv6` prove there is no evaluation error.

| Indirect form | Covered by |
|---|---|
| `14.15.16.17/32`, any CIDR containing it, `0.0.0.0/0` | `ipRangeContains` |
| IP hidden in `sourceAddressPrefixes[]` next to valid entries | inner `count` |
| `*` / `Internet` | literal / tag list |
| Rule inline in an NSG PUT | outer `count` |
| Start-end range `14.15.16.1-14.15.16.30` | rejected by the NSG API itself |
| Microsoft service tags | none covers this IP (checked against the service-tag API; add a tag to the parameter if that changes) |
| `VirtualNetwork` tag, source ASG | policy 2b |

## 2b. Address spaces (companion to 2)

The `VirtualNetwork` tag expands to the VNet's own address space plus peered and on-premises (gateway) space. A source
ASG expands to the private IPs of its NICs, which come from VNet space. A VNet can legally use a public range, so the
tag *could* include 14.15.16.17. Banning the tag would block every legitimate VNet rule. Instead:

```
DENY if (type == virtualNetworks     AND count(addressSpace.addressPrefixes[*]             where covers IP) > 0)
     OR (type == localNetworkGateways AND count(localNetworkAddressSpace.addressPrefixes[*] where covers IP) > 0)
```

Remaining gap: prefixes learned over BGP (VPN or ExpressRoute) and peerings to VNets outside this subscription's
policy scope. Closing them needs network controls such as route filters or Azure Firewall; Azure Policy cannot see them.

## 3. Heinz / Doofenshmirtz

The resource body does not say who sends the request. `requestContext().identity` is the only request-time view
of the caller, and it supports `idtyp`, `appid`, `acrs` and the object ID. A probe definition using
`givenName`, `surname`, `given_name`, `family_name` and the full claim URIs was rejected with
`InvalidRequestContextIdentityExpression`. Name matching is therefore split into two steps:

```
directory step (outside policy):
    ids = Graph users?$filter=givenName eq 'Heinz' or surname eq 'Doofenshmirtz'   (OR, exact match)

request step (policy):
    DENY if tryGet(identity, '.../objectidentifier') in blockedUserObjectIds
        AND (type == securityRules OR (type == NSG AND count(securityRules[*]) > 0))
```

- `tryGet` returns null when the claim is missing, so there is no evaluation error.
- Any rule is blocked, Allow or Deny, as the requirement asks.
- The ID list must be refreshed when users are added or renamed, for example by a scheduled job that patches the
  assignment parameter.
- A service principal or managed identity controlled by Heinz has a different object ID. Pipelines need their own
  RBAC controls.
- Compliance scans show this policy as `NotApplicable`. Only live requests prove it, which tests
  `user-*-blocked-id` (deny) and `user-*-other-id` (allow) do.
- Updating an NSG that already holds rules counts as a rule write. Azure Policy cannot diff old and new rules.

## Assignments

| Assignment | Scope | Parameters |
|---|---|---|
| 4 × `aryon-deny-*` | subscription | `blockedSourceTags=["Internet"]`, `blockedUserObjectIds=[resolved IDs or placeholder]` |
| `aryon-test-*` | test NSGs / test resource group | fixtures for tests, including the tester's own ID |

Deny policies do not touch existing resources and do not need a managed identity. An existing non-compliant rule
is reported as non-compliant, and a later PUT of its NSG is blocked until the rule is fixed.
