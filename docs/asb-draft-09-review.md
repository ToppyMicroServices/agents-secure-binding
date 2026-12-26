# Internet-Draft -09 review record

Reviewed on 8 December 2026.

## Review outcome

Four independent reviewers examined the core security profile, Human integration, AIMS and implementation claims, and English prose. Their changes are incorporated in the [draft](../drafts/draft-okutomi-session-bound-agent-identity-09.md).

| Reviewer | Scope | Changes incorporated |
| --- | --- | --- |
| Core security | Inheritance from SBAIP-08, key roles, channel construction, delegation, replay and recovery | Restored the complete core requirements; preserved the context vector; clarified authorized audience narrowing; changed the single-use claim to admission rather than external effect; verified the RFC9846 update. |
| Human coordination | AHI-01 coverage and current implementation | Restored atomic delegation, response lineage, applicability, durable wait conditions, fencing, authorized recovery order, and discovery restrictions; confirmed SQLite ingress transactions and recovery are implemented. |
| AIMS and least privilege | Comparison, optimizer, independent checks, mandates, executor and AWS evidence | Consolidated the comparison; retained implemented minimum-authority claims; defined positive implication closure; prevented Human handling from bypassing a mandate that disallows automatic execution. |
| English and structure | Natural wording, repeated examples, qualifications and responsibility | Removed repeated scenarios and caveats; replaced abstract phrases with concrete actors and actions; clarified the objective, approval-service responsibility, audit evidence, and abstract. |

## Source mapping

Primary sources are [SBAIP-08](https://datatracker.ietf.org/doc/html/draft-okutomi-session-bound-agent-identity-08), [AHI-01](https://datatracker.ietf.org/doc/html/draft-okutomi-agent-human-interaction-01), and [AIMS-01](https://datatracker.ietf.org/doc/html/draft-ietf-wimse-aims-01). Implementation evidence is pinned to source revision `0492fbd2cd432efd7c86f8d9eed8d8c259667b4d` in the draft's references.

### SBAIP-08

| Source | Integrated draft | Treatment |
| --- | --- | --- |
| 1: Introduction | 1 | Replaced repeated invoice scenarios with the acceptance problem and operation model. |
| 2-5: Terminology, scope, invariant, conformance | 2-5 | Retained and extended for selected optional profiles. |
| 6: Acceptance model | 6 | Replaced repeated scenarios with the D0-D7 table; retained the nonempty expected-context requirement. |
| 7-8: Assertion and threat model | 7-8 | Retained; added optional sub-results and admission failure cases. |
| 9: Existing mechanisms | 9 | Retained and added the AIMS comparison. |
| 10-14: Binding, grant, proof, channel and attestation | 10-14 | Retained the requirements and constructions; removed illustrative attestation transformations. |
| 15: Verification procedure | 15, 5, Appendix B | Retained the procedure; moved the positive-vector requirement to conformance and 24 negative cases to the test appendix. |
| 16-17: Freshness and canonical values | 16-18 | Retained; added the exact operation descriptor and execution boundary. |
| 18: Deployment topologies | 23 | Retained. |
| 19: Privacy | 24 and 21.8 | Retained and extended for Human relationships and contacts. |
| 20: Caching and recovery | 25 | Retained and extended with atomic admission, outcome evidence and authorized reconciliation. |
| 21-22: Security and IANA | 26-27 | Retained. |
| Appendix A: HTTPS sketch | 10 | Removed the illustrative wire sketch; its binding obligations remain in Section 10. |
| Appendix B: Context vector | Appendix A | Preserved the 361-byte context and all four SHA-256 outputs. |
| Appendix C: Limitations | 8, 24, 25, Appendix A | Placed trust assumptions, privacy and outcome boundaries with their respective requirements; removed repeated examples. |

All 80 source blocks containing BCP14 requirement words are retained after whitespace normalization and the editorial change from `public-key` to `public key`. BCP14 markup was added without changing the words. The normative TLS reference now points to [RFC9846](https://www.rfc-editor.org/rfc/rfc9846.html), which replaces RFC8446. Its Sections 1.2 and 7.5 preserve the TLS 1.3 exporter interface used here; the ASB constructions and vector are unchanged.

### Agent-Human Interaction-01

| Source | Integrated draft | Preserved content |
| --- | --- | --- |
| 1-2: Problem and scope | 1, 3, 21 | Cross-domain continuity; optional overlay; selected Task and Action protocols retain their wire formats and state machines. |
| 3: Overlay model | 2, 21.1 | Human, Agent, Tool, Participant, Actor, Assignment, Action and Interaction Event. |
| 3.1: Consultation illustration | 21.4-21.5 | Preserved the response/material/applicability rules; omitted the domain-specific story. |
| 4.1: Responsibility and execution | 21.2 | Independent lifecycles, terminal Assignment history, durable waits, confirmed pause, takeover fencing and cancellation recovery. |
| 4.2: Delegation | 19, 21.3 | Accepted parent, offered child, authority-digest checks and atomic parent-event/child/record storage. |
| 4.3: Append-only history | 21.4 | Question lineage, same-author correction and withdrawal, INTERIM and FINAL semantics. |
| 4.4: Response applicability | 21.5 | Selected event, reviewed materials, conditions, validity, history revision and unresolved competing corrections. |
| 5: Discovery and reachability | 21.8 | Exclusion from Agent discovery, scoped consent, pairwise candidates, separate contact approval, relay access and revocation. |
| 6: Exact operation binding | 18, 21.6-21.7, 22, 25.1 | Trusted identity sources, exact digest, distinct outcome types, fresh authentication, stable event identity and authorized recovery order. |
| 7: Protocol binding | 10, 21.10 | Supported operations, namespaces, encodings, concurrency, state mappings, visibility and acknowledgment rules. |
| 8: Dependency safety | 21.9 | Dependency semantics, authenticated satisfaction and limits of local deadlock observations. |
| 9: Implementation status | Appendix C | Implemented surfaces, current Human assurance and the full state vocabulary. |
| 10-11: Security and privacy | 8, 21, 22, 24-26 | Authentication/attribution/approval boundaries, current authority, lease fencing, contact secrecy and purpose-limited retention. |
| 12: IANA | 27 | No allocations. |

## Validation

- `xml2rfc` 3.35.0 validates the RFCXML and generates TXT and HTML.
- `idnits` 3.4.0 returns **0 errors and 0 warnings**. Its two comments report unavailable Datatracker status lookups. The online RFC check identified the obsolete TLS reference, which was corrected against the RFC Editor's published RFC9846.
- All 80 inherited BCP14 blocks are present. The original 24 core acceptance cases and 22 additional profile cases are specified in Appendix B.
- The grant-hash and channel constructions retain their original bytes. Independent computation matches the context vector and all four digest values.
- XML cross-references resolve and anchors are unique. Generated HTML internal section links resolve. The TXT edition stays within 72 columns.
- Markdown, TXT and HTML are generated from one RFCXML source with `scripts/render-asb-draft.py`.

The Datatracker API rejected the validator's automated document-status lookups with HTTP 403. Central source versions were checked through the published pages above; an automated status check of every inherited draft reference is not recorded as complete. The acceptance cases are specification requirements, not a claim that new implementation tests ran in this documentation revision.

## Reproduce

```sh
python -m pip install xml2rfc==3.35.0
python scripts/render-asb-draft.py
npx --yes @ietf-tools/idnits@3.4.0 --offline --output json \
  drafts/draft-okutomi-session-bound-agent-identity-09.xml
git diff --check
```
