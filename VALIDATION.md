# Validation results

**41/41 live scenarios behaved as expected** (9 UDP, 23 source IP, 5 address space, 4 caller identity).

Each case is a real ARM request in resource group `aryon-policy-validation`. A deny counts only if Azure returned `RequestDisallowedByPolicy` naming the expected definition, with no evaluation error.

| Case | Policy | Path | Expected | HTTP | Result | Time (Asia/Jerusalem) |
| --- | --- | --- | --- | --- | --- | --- |
| [`addr-lng-bad`](evidence/test-addr-lng-bad.json) | Address space | localNetworkGateways | deny | 403 | PASS | 21:55:37 |
| [`addr-lng-safe`](evidence/test-addr-lng-safe.json) | Address space | localNetworkGateways | allow | 201 | PASS | 21:56:17 |
| [`addr-vnet-bad`](evidence/test-addr-vnet-bad.json) | Address space | virtualNetworks | deny | 403 | PASS | 21:54:55 |
| [`addr-vnet-mixed`](evidence/test-addr-vnet-mixed.json) | Address space | virtualNetworks | deny | 403 | PASS | 21:54:55 |
| [`addr-vnet-safe`](evidence/test-addr-vnet-safe.json) | Address space | virtualNetworks | allow | 201 | PASS | 21:55:01 |
| [`ip-all-v4`](evidence/test-ip-all-v4.json) | Source IP | child | deny | 403 | PASS | 21:52:10 |
| [`ip-augmented-bad`](evidence/test-ip-augmented-bad.json) | Source IP | child | deny | 403 | PASS | 21:52:14 |
| [`ip-augmented-good`](evidence/test-ip-augmented-good.json) | Source IP | child | allow | 200 | PASS | 21:52:50 |
| [`ip-deny-rule`](evidence/test-ip-deny-rule.json) | Source IP | child | allow | 200 | PASS | 21:54:16 |
| [`ip-exact`](evidence/test-ip-exact.json) | Source IP | child | deny | 403 | PASS | 21:51:31 |
| [`ip-host-cidr`](evidence/test-ip-host-cidr.json) | Source IP | child | deny | 403 | PASS | 21:51:32 |
| [`ip-inline-array`](evidence/test-ip-inline-array.json) | Source IP | inline | deny | 403 | PASS | 21:54:17 |
| [`ip-inline-correlated`](evidence/test-ip-inline-correlated.json) | Source IP | inline | allow | 200 | PASS | 21:54:54 |
| [`ip-inline-exact`](evidence/test-ip-inline-exact.json) | Source IP | inline | deny | 403 | PASS | 21:54:16 |
| [`ip-inline-tags-ipv6`](evidence/test-ip-inline-tags-ipv6.json) | Source IP | inline | allow | 200 | PASS | 21:54:53 |
| [`ip-internet`](evidence/test-ip-internet.json) | Source IP | child | deny | 403 | PASS | 21:53:32 |
| [`ip-ipv6`](evidence/test-ip-ipv6.json) | Source IP | child | allow | 200 | PASS | 21:53:13 |
| [`ip-load-balancer`](evidence/test-ip-load-balancer.json) | Source IP | child | allow | 200 | PASS | 21:53:36 |
| [`ip-other-ip`](evidence/test-ip-other-ip.json) | Source IP | child | allow | 200 | PASS | 21:52:51 |
| [`ip-other-pair`](evidence/test-ip-other-pair.json) | Source IP | child | allow | 201 | PASS | 21:52:13 |
| [`ip-outbound`](evidence/test-ip-outbound.json) | Source IP | child | allow | 200 | PASS | 21:53:56 |
| [`ip-pair-cidr`](evidence/test-ip-pair-cidr.json) | Source IP | child | deny | 403 | PASS | 21:52:12 |
| [`ip-private-ip`](evidence/test-ip-private-ip.json) | Source IP | child | allow | 200 | PASS | 21:52:53 |
| [`ip-regional-tag`](evidence/test-ip-regional-tag.json) | Source IP | child | allow | 200 | PASS | 21:53:34 |
| [`ip-subnet`](evidence/test-ip-subnet.json) | Source IP | child | deny | 403 | PASS | 21:51:33 |
| [`ip-vnet-tag`](evidence/test-ip-vnet-tag.json) | Source IP | child | allow | 200 | PASS | 21:53:34 |
| [`ip-wide-cidr`](evidence/test-ip-wide-cidr.json) | Source IP | child | deny | 403 | PASS | 21:51:34 |
| [`ip-wildcard`](evidence/test-ip-wildcard.json) | Source IP | child | deny | 403 | PASS | 21:52:11 |
| [`udp-any-protocol`](evidence/test-udp-any-protocol.json) | UDP | child | deny | 403 | PASS | 21:46:57 |
| [`udp-deny-rule`](evidence/test-udp-deny-rule.json) | UDP | child | allow | 200 | PASS | 21:47:18 |
| [`udp-icmp`](evidence/test-udp-icmp.json) | UDP | child | allow | 200 | PASS | 21:47:39 |
| [`udp-inbound`](evidence/test-udp-inbound.json) | UDP | child | deny | 403 | PASS | 21:46:57 |
| [`udp-inline-correlated`](evidence/test-udp-inline-correlated.json) | UDP | inline | allow | 200 | PASS | 21:47:42 |
| [`udp-inline-forbidden`](evidence/test-udp-inline-forbidden.json) | UDP | inline | deny | 403 | PASS | 21:47:40 |
| [`udp-inline-wildcard`](evidence/test-udp-inline-wildcard.json) | UDP | inline | deny | 403 | PASS | 21:47:41 |
| [`udp-outbound`](evidence/test-udp-outbound.json) | UDP | child | allow | 201 | PASS | 21:47:17 |
| [`udp-tcp`](evidence/test-udp-tcp.json) | UDP | child | allow | 200 | PASS | 21:47:38 |
| [`user-child-blocked-id`](evidence/test-user-child-blocked-id.json) | Caller (listed ID) | child | deny | 403 | PASS | 21:56:37 |
| [`user-child-other-id`](evidence/test-user-child-other-id.json) | Caller (other ID) | child | allow | 201 | PASS | 21:56:39 |
| [`user-inline-blocked-id`](evidence/test-user-inline-blocked-id.json) | Caller (listed ID) | inline | deny | 403 | PASS | 21:56:38 |
| [`user-inline-other-id`](evidence/test-user-inline-other-id.json) | Caller (other ID) | inline | allow | 200 | PASS | 21:56:41 |

## Platform facts recorded

- `requestContext().identity` rejects givenName/surname keys: HTTP 400 `InvalidRequestContextIdentityExpression` ([response](evidence/identity-probe-definition.json)).
- Graph user search in this tenant: HTTP 403 `Authorization_RequestDenied` ([response](evidence/matching-users.json)).
- No Azure service tag covers 14.15.16.17 at the time of the check ([snapshot](evidence/service-tags.json)).
- NSG API rejects `numeric-udp-protocol` input itself (HTTP 400 `SecurityRuleInvalidProtocol`), so no policy branch is needed ([response](evidence/format-numeric-udp-protocol.json)).
- NSG API rejects `source-ip-range` input itself (HTTP 400 `SecurityRuleInvalidAddressPrefix`), so no policy branch is needed ([response](evidence/format-source-ip-range.json)).
