# Aryon: Azure Policy assessment

Four custom policy definitions, assigned at **subscription scope** in *Interview 1*.
Each one was tested against live ARM requests ([VALIDATION.md](VALIDATION.md)).

| # | Requirement | Definition | How it works |
|---|---|---|---|
| 1 | No inbound UDP rules | [aryon-deny-inbound-udp](policies/aryon-deny-inbound-udp.json) | Denies Inbound + Allow rules with protocol `Udp` or `*` (Any also permits UDP) |
| 2 | No inbound rules from 14.15.16.17 | [aryon-deny-source-ip](policies/aryon-deny-source-ip.json) | Denies Inbound + Allow rules whose source covers the IP: literal, any CIDR containing it, inside `sourceAddressPrefixes[]`, `*`, `Internet` |
| 2b | Closes the indirect path of #2 | [aryon-deny-address-space-ip](policies/aryon-deny-address-space-ip.json) | Keeps the IP out of the `VirtualNetwork` tag and ASGs by denying VNet / on-prem address spaces that contain it |
| 3 | No rules by Heinz / Doofenshmirtz | [aryon-deny-prohibited-users](policies/aryon-deny-prohibited-users.json) | Denies rule writes when the caller's object ID (`requestContext().identity`) is in the list |

Policies 1, 2 and 3 cover **both write paths** for a rule: the child resource
`networkSecurityGroups/securityRules` and rules inline in an NSG PUT. Inline rules are checked through
`count` over `securityRules[*]`, so all conditions must match within the same rule.

The step-by-step logic, data representation and design decisions are in [EXPLANATION.md](EXPLANATION.md).

## Platform limitations found during the work

1. **Azure Policy cannot read the caller's name.** `requestContext().identity` accepts only `idtyp`, `appid`, `acrs` and the
   object ID. Azure rejects definitions that use `givenName` / `surname` claims
   ([evidence](evidence/identity-probe-definition.json)). Policy 3 therefore takes the users' **object IDs** as a
   parameter, resolved in Entra ID with
   `givenName eq 'Heinz' or surname eq 'Doofenshmirtz'`. This account gets HTTP 403 on that directory query
   ([evidence](evidence/matching-users.json)), so the subscription assignment holds a placeholder ID. Tests use
   two pilot assignments: one lists the tester's ID and must deny, the other lists a non-matching ID and must allow.
2. **Service tags are opaque to policy.** Policy cannot expand `VirtualNetwork` (or an ASG) into IP ranges. Policy 2b
   handles this at the source: no VNet or local network gateway may contain 14.15.16.17, so the tag cannot
   include it. Routes learned over BGP and peerings to VNets outside this subscription remain out of reach.

## Run it

Requires Python 3 and `az login` in the stated tenant.

```bash
python3 build_policies.py        # regenerate policies/*.json (offline)
python3 deploy.py                # create/update definitions + subscription assignments
python3 run_pilot.py setup       # test NSGs + pilot fixture assignments
#   ... wait ~30 min for assignments to take effect ...
python3 run_pilot.py archive     # move old evidence aside
python3 run_pilot.py all         # live tests -> evidence/test-*.json
python3 capture_submission.py    # read back deployed state
python3 summarize_validation.py  # VALIDATION.md
python3 verify_submission.py     # offline consistency checks
```

`preflight.py` runs the read-only discovery checks (aliases, service tags, Graph). `probe_identity_claims.py` reproduces
the identity-claim finding. `policies/subscription-deployment.json` is an ARM alternative to `deploy.py`.
