# O09 application checks for the Linux reference build

## Boundary

Use the [O09 proposal](o08-o09-application-evidence.md#o09) tracked in
[#110](https://github.com/ToppyMicroServices/agents-secure-binding/issues/110).
The application must keep execution evidence and derived fields out of ordinary
diagnostics, metrics, traces and outbound propagation. It must still support
authorized verification, recovery and audit. A missing log cannot prove that
nothing happened. [SSOT §§17, 19 and 23](SSOT.md) apply. This is an application
check with synthetic effects. It adds no ASB message or v1 requirement.

The reference includes Linux S3 Preview, the least-privilege HTTP fixture,
Human Preview and the local Cocos boundary at main
`f14e0c178a02fb49122c134a9ff6a1e5d8d82de3`. The combined test base
`0ff19b55c915938cc3a82b01f5e3c023899546b3` includes the exact
[#120](https://github.com/ToppyMicroServices/agents-secure-binding/pull/120),
[#125](https://github.com/ToppyMicroServices/agents-secure-binding/pull/125) and
[#130](https://github.com/ToppyMicroServices/agents-secure-binding/pull/130)
heads. Keep the criteria in those reviews. The application boundary excludes
other builds, the earlier S3 release, site-specific forwarding, external
subscriber policies, remote acknowledgements, timing channels and physical
power loss. Deployment owners need independent evidence for those boundaries.

## Required observations before acceptance

1. **O09-D / O09-P.** Follow the [counter scenarios](o09-reconciliation-diagnostics.md).
   A readable line alone cannot establish successful sync. Count a successful
   append only after a full write, sync and close, and a lost acknowledgement
   only after that success. Inject write, sync and close failures as separate
   negative controls. Denied execution must do no work. After authorized
   terminal readback, revoke current authority and require a dedicated proof
   obtained before revocation to return only the fixed denial. Neither stored
   receipts, dispatch counts nor lookup counts may change. Keep both genuine
   TLS log controls. Require all six scenarios in separate test processes and
   the same-input pair together. Check complete stdout against the expected
   Go test lifecycle, empty stderr and exit zero. Missing, skipped, duplicate,
   truncated or additional output fails. Keep subprocess output private.
2. **O09-S.** Retain the [authorized S3 pair and lost acknowledgement](o09-cocos-status.md).
   Use a connected collector with transport credentials but no recovery
   authority. Require only a fixed rejection on attempted result readback,
   alongside the existing GET and POST metrics controls. Require fresh
   protected readback, no extra worker calls and no change to ordinary
   events. Exercise the same distinction on the built binary. Keep status,
   health, check, backups and inspect output on the private operator channel.
   For the installed systemd unit require one validated journal envelope per
   stopped-copy outcome and different observed invocations. Unknown metadata,
   a missing observation or an incomplete command cannot pass.
3. **O09-Q.** Hold the S3 writer while filling the bounded queue. Vary
   protected success, refusal and unknown results. No event, suppression
   delta or outcome change may follow from those results. Confirm suppression
   with an ordinary overflow, then check complete delivered diagnostics on
   recovery. Independently check that a full Cocos runner queue applies
   backpressure, drains in order once released and retains the warning.
   A stalled sink cannot be claimed as delivered. Keep shutdown bounds.
4. **O09-M.** Compare the actual Cocos State and Result middleware for
   different synthetic results and a service error. Pin the complete
   Prometheus families, labels, sample counts, quantiles, sums and clock
   fields under controlled time. Observe the existing gRPC server stats
   handler with test-only in-memory instrumentation. Require a successful
   role-authorized read of two different payloads and a denied non-consumer
   with zero result bytes. Require positive span and metric capture,
   check method, transport status, allowed endpoint metadata, cardinality
   and duration, and reject extra result-related fields or events. This
   tests the hook. It does not establish a deployed exporter. Preserve the
   [VM controls](o09-cocos-result-separation.md) including the authorized
   consumer, denied readers, separate worker ledger and ordinary diagnostics.
5. **O09-R.** Recheck the [Human binary](o09-human-preview-output.md),
   [supported recovery paths](o09-coordination-recovery-scope.md), fake CLI
   and HTTP projection, and [successive VM jobs](o09-cocos-next-ingress.md).
   Verify the source and configuration for each separate process. Classify
   unconnected destinations explicitly. Require Linux reference evidence for
   the named controls, including negative tests that remove observations.
   Require clean fixed-source independent replay and applicable CI before
   integration. Preserve prior failures as evidence. Skips never count.

Use synthetic data, private temporary storage, local sockets and NIC-less
guests. Do not run live provider tests or use a shared host service manager.
No production state transition, authorization or cryptographic change is
planned. Prior bounded models cover their stated assumptions only.

### Additional gRPC observation

Use the workspace's actual agent server, client stats handlers and signed
Result method over a private Unix socket. A test-only backend supplies two
successful byte strings of different lengths and two private errors with
the same RPC code. An unrelated role must get no bytes. Keep RPC results
and error details intact for the authorized caller. Compare both client
and server observations. The allowed telemetry consists of the method,
RPC system, status code, endpoint, independently generated span identities
and timing. No free-form result text in span status, events, attributes or
metric dimensions. Fail if either side disappears. Establish a failing
observation before any product edit. The default commands install no
collector for these hooks. A recording SDK in the test does not prove an
export in a running deployment.

### Same decision with and without the acknowledgement

Keep the six separate recovery processes and the combined lost-commit
and lost-refusal process. Add an eighth observation for the ordinary
success and lost-commit cases in one process. Start each with a fresh
copy of the same closed database and the original authority and keys.
Require the same operation, request, one successfully synchronized
increment and identical final evidence. With the acknowledgement, require
immediate success and no lookup. Without it, require UNKNOWN and the
full four-query recovery sequence. No second dispatch is allowed. Apply
the same diagnostic and revocation checks to both runs. Separately
exercise the checker with a missing member of the comparison.

### Library logging controls

The Cocos agent already overrides the shared State and Result logger.
Its two protobuf handlers copy the message and omit structured attributes.
Check the reusable components separately with a capturing JSON handler
that keeps attributes. For two private results, a failure and a denial,
require one fixed State debug record and one fixed Result info record.
The caller must receive the original state, bytes and error. Use the
disabled algorithm as a local failure control through the runner and
agent. Require their existing error and warning messages, the Failed
lifecycle event and the error on consumer readback. No runner response
text or extra attributes may appear on these two log records. Preserve
the distinction between these worker diagnostics and authoritative
execution evidence. Do not run Docker or access a provider.
