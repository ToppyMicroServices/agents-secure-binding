# Integrated Agent and Human acceptance profile

The integrated specification is maintained in [Internet-Draft -09](../drafts/draft-okutomi-session-bound-agent-identity-09.md). Its [RFCXML source](../drafts/draft-okutomi-session-bound-agent-identity-09.xml) generates the Markdown, TXT, and HTML editions.

The draft preserves the acceptance requirements of SBAIP-08 and integrates the substantive coordination rules of Agent-Human Interaction-01. It adds independently verified minimum authority, cumulative delegation limits, exact operation admission, and recovery.

## Specification map

| Subject | Draft section |
| --- | --- |
| Core acceptance, D0-D7, scoped assertions | 4-7 |
| AIMS comparison | 9.1 |
| Binding profiles, grants, proofs, channel construction | 10-16 |
| Canonical operation and execution boundary | 17-18 |
| Delegation and cumulative limits | 19 |
| Verified minimum authority and enforcement | 20 |
| Human responsibility, delegation, response history and applicability | 21 |
| Human evidence and separate approval channels | 22 |
| Topologies, privacy, admission and recovery | 23-25 |
| Security and IANA considerations | 26-27 |
| Context vector, acceptance cases, implementation status | Appendices A-C |

## Implemented foundation

The repository implements finite least-privilege optimization, independent optimality verification, portable optimality certificates, exact-action mandates and capabilities, and durable execution admission. The [Linux S3 qualification record](s3-release-qualification.md) documents tests against AWS, including permission boundaries, recovery, and credential renewal.

The [Human ingress profile](asb-taskcoord-human-request-binding-v1.md) binds a gateway Actor, registered Human Participant, and exact request. Its SQLite transaction includes replay consumption, coordination state, outbox records, and the original response. Recovery uses a separate authenticated request. The current assurance class is `gateway-asserted-for-human`.

The draft's implementation appendix identifies these capabilities and the additional requirements for independent Human confirmation and shared delegation-budget enforcement.

## Review and rendering

[The review record](asb-draft-09-review.md) contains the four review outcomes, source mappings, and validation results. To regenerate the review copy and standard Internet-Draft formats:

```sh
python scripts/render-asb-draft.py
```

The renderer requires `xml2rfc`. RFCXML is the source to edit; the other editions are generated.
