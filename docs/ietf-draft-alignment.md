# ASB and the December 2026 Internet-Drafts

Compared on 18 December 2026. The [SSOT](SSOT.md) defines repository behavior.
The [supported API](API_COMPATIBILITY.md) preserves the Direct-Agent v1 wire
profile across the Go module migration to `/v2`. [`draft06-v2`](draft06-a2a-profile.md)
remains an experimental profile name. Neither profile claims full conformance
to these drafts.

See the [local -10 proposal](../drafts/README.md) for suggested changes to the public text and the corresponding model checks. The [Go verification notes](../drafts/GO_CONFORMANCE.md) cover the opt-in draft-10 profiles and all 44 rejection cases.

## Which text to use

[SBAIP-09](https://datatracker.ietf.org/doc/html/draft-okutomi-session-bound-agent-identity-09) and [Agent-Human Interaction-02](https://datatracker.ietf.org/doc/html/draft-okutomi-agent-human-interaction-02)
were published on 13 December 2026 as individual Internet-Drafts with intended
status Informational. They expire on 16 June 2027. They carry no product
certification or IETF consensus.

| Document | SHA-256 of the exact XML bytes |
| --- | --- |
| [Public SBAIP-09](https://www.ietf.org/archive/id/draft-okutomi-session-bound-agent-identity-09.xml) | `623466a8c0a4843b35750fa74110232dc005025e477d74f7f45286489e22b888` |
| [Public Human-02](https://www.ietf.org/archive/id/draft-okutomi-agent-human-interaction-02.xml) | `a11f5a1647c8c3ba6bf351b89831d762c25170a3cc84511203c2f1321c632024` |
| [Earlier proposal in PR #109](https://github.com/ToppyMicroServices/agents-secure-binding/blob/f7f691d0859db9771ef1fe4d8fd79f862a9b3628/drafts/draft-okutomi-session-bound-agent-identity-09.xml) | `6f6ca5d935f470bceba9bef220423a427b0f6378a29774fb61a2ffbf6bf749b5` |

The proposal and public SBAIP document share a revision number. The
[Tamarin note](../formal/tamarin/README.md) refers to the proposal. Use
the document link alongside each section number or test ID.

| Earlier repository proposal | Public text and remaining ASB work |
| --- | --- |
| Section 18, exact operation | Public SBAIP Section 18 covers topologies. See [SBAIP Section 20](https://datatracker.ietf.org/doc/html/draft-okutomi-session-bound-agent-identity-09#section-20) and [Human Section 6](https://datatracker.ietf.org/doc/html/draft-okutomi-agent-human-interaction-02#section-6) for operation identity and recovery. |
| Section 20, minimum authority | Public [Sections 6 and 15](https://datatracker.ietf.org/doc/html/draft-okutomi-session-bound-agent-identity-09#section-15) separate the target and effective authorization. ASB's least-privilege execution Preview has additional application-specific obligations. |
| Sections 21–22, Human | Use the separate Human-02 draft. [Section 9](https://datatracker.ietf.org/doc/html/draft-okutomi-agent-human-interaction-02#section-9) reports experiments on [6e6acd55](https://github.com/ToppyMicroServices/agents-secure-binding/commit/6e6acd55f3ae6f2b41a9cfb724ca5bdb60e70e83) with explicit limits. |
| Sections 24–25, telemetry and admission | Public [Section 19](https://datatracker.ietf.org/doc/html/draft-okutomi-session-bound-agent-identity-09#section-19) covers privacy and logging. Section 20 covers caching, replay and recovery. [O08 and O09](o08-o09-application-evidence.md) have executable checks for a synthetic application boundary and the Linux S3 Preview. External effects, site access controls and forwarding still need deployment evidence. |
| Appendix B, 24 C, 9 O, 9 H and 6 M checks | Public [Appendix B](https://datatracker.ietf.org/doc/html/draft-okutomi-session-bound-agent-identity-09#appendix-B) instead gives a non-normative context vector. The 48 identifiers belong to the earlier proposal. The M01–M06 cases address verified minimum authority. Public §15.2 lists 31 rejection cases for supported features. |

## Public SBAIP-09 comparison

- [Sections 5–6](https://datatracker.ietf.org/doc/html/draft-okutomi-session-bound-agent-identity-09#section-5) require a named binding profile.
  ASB v1 uses D0–D6. Public D6 checks the resource and operation. D7 checks
  what the grant and local policy both permit. Keep these observations separate
  in a mapping, even when a verifier groups diagnostics. Section 15 permits
  an explicit grant/proof version pair such as a v1 grant and a v2 proof.
- [Section 7](https://datatracker.ietf.org/doc/html/draft-okutomi-session-bound-agent-identity-09#section-7) defines a scoped assertion with profile,
  channel, actor, authority, interaction, replay confirmation, effective
  authorization and one overall expiry. Supporting evidence may be separate.
  The [v1 projection](../pkg/production/profile.go) exposes individual expiry
  fields. An application would need to map the remaining values and the
  aggregate deadline. [Experimental V2](../pkg/atls/identitypolicy/accepted_assertion_v2.go)
  explicitly separates assertion expiry from replay retention.
- [Section 13.2](https://datatracker.ietf.org/doc/html/draft-okutomi-session-bound-agent-identity-09#section-13.2) specifies the nine-field
  `SBAIP-CONTEXT-v2` encoding. Both [v1 constructions](../interop/direct-v1/README.md)
  have different preimages. The [V2 vector](../interop/draft06-v2/appendix-b-context.json)
  reproduces the 361 octets and all four hashes from public Appendix B.
  Its context SHA-256 is
  `5e667cbd7d74e96d89a0cb346a68e4879da4d0335ae9a751fbb5ce9f8df1e1df`.
  The supplied SPKI and exporter outputs are synthetic.
- The same section requires unregistered private labels to begin with the
  ASCII prefix `EXPERIMENTAL`. Neither v1 `Attestation` nor the example's
  `EXPORTER-Agents-Secure-Binding-A2A-v2` appeared in the
  [IANA TLS Exporter Labels registry](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#exporter-labels)
  on the comparison date. Neither begins with that prefix. Preserve existing
  labels for compatibility. A future interoperable profile needs appropriate
  registration or a separately versioned private label, without fallback.
- [Sections 15–16](https://datatracker.ietf.org/doc/html/draft-okutomi-session-bound-agent-identity-09#section-16) reserve the nonce in a verifier or
  audience namespace, independent of other fields. The mark survives late
  rejection and must cover the last applicable assertion, proof, challenge
  or nonce expiry. V1 reserves a tuple. The production deadline covers the
  joint validity of grant and proof with skew. Experimental V2 reserves
  audience plus nonce through the later of proof and challenge expiry.
  Any extra nonce lifetime must also be accounted for in a draft mapping.
- [Section 20](https://datatracker.ietf.org/doc/html/draft-okutomi-session-bound-agent-identity-09#section-20) recommends strongly consistent replay
  commit for shared one-shot or non-idempotent use. Enforce the configured
  consistency requirement. [Replica acknowledgements](redis-failover-runbook.md)
  alone cannot guarantee arbitrary failover durability. For operations in
  scope, use a fresh proof and nonce for each attempt with the same scoped
  operation identifier and request digest. Enforce at most one start for
  a non-idempotent operation and reconcile uncertain effects. A replay mark
  alone cannot establish the outcome.

## Reproducible evidence

Run these from the repository root with the documented toolchains.

```sh
sh interop/direct-v1/check-releases.sh
python3 interop/draft06-v2/verify_context_vector.py interop/draft06-v2/appendix-b-context.json
python3 interop/draft06-v2/verify_wire_fixture.py examples/a2a-multiprocess/testdata/draft06-v2-wire.json
```

These local checks cover fixed vectors and selected verifier behavior.
[Formal checks](../formal/MODEL_MAP.md) have their own assumptions.
Interoperability with another vendor, a live provider, fleet-wide key
disablement, and production Human or S3 deployment remain outside this evidence.
