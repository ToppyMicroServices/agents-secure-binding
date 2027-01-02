# Changelog

## Unreleased (v2.0.0-rc.4 candidate)

- Keep Direct-Agent v1 wire bytes, public verification APIs and replay
  domains stable. Document the reference and production encodings and
  compare signed vectors with v1.1.1 and v2.0.0-rc.3.
- Recheck role-specific trust after replay confirmation and round Redis
  retention up to milliseconds. Trust sources must allow repeated reads.
  A failed final check withholds the identity and preserves the reservation.
- Add Quint and Tamarin coverage for replay, failover and observed key
  disablement. Check the ProVerif query sets and three finite TLA+ models in CI.
- Record the [differences from public SBAIP-09 and Human-02](docs/ietf-draft-alignment.md).
  Experimental profiles and deployment qualification retain their prior scope.
- Remove operation correlation and S3 outcome events from Preview service
  diagnostics. STS session names now use fresh randomness. Use protected
  readback for outcomes. Add [O08 and O09 checks](docs/o08-o09-application-evidence.md)
  for denied mutations, recovery, ordinary logs and outbound requests.
- Update the build toolchain to Go 1.26.12. Improve local approval recovery,
  receipt handling and APT metadata maintenance.

## v2.0.0-rc.3

- Add the local Human approval Preview with four distinct decisions. Only
  approval permits a change; an undecided Human judgment remains separate
  from an unknown execution result.
- Add experimental Human Coordination, Task–Action lifecycle, single-host
  SQLite recovery, durable relay state and an opt-in Cloudflare notification
  adapter. Notification acknowledgement does not grant Human approval.
- Verify GGUF and Safetensors/LoRA model bundles under the documented runtime
  restrictions, and reject external model APIs without verifiable evidence.
- Reject missing, malformed and sample evidence when attestation is required;
  record direct GCP SNP and limited Azure MAA verification evidence.
- Bind Agent RPC proofs to the intended VM and run, recheck authority before
  state changes, and harden runtime isolation and resource lifecycles.
- Add Preview distribution tooling, Linux package lifecycle checks, and
  native execution checks for downloaded Human binaries. Distribution does
  not change component support status or qualify production APT delivery.
- Update Go to 1.26.10 and refresh dependencies, including JOSE 4.1.6,
  chi 5.5.0 and protobuf 1.36.12.

The supported Direct-Agent v1 API boundary is unchanged. Human, model-runtime,
least-privilege and delivery features retain their documented Preview or
experimental status. SNP, TDX and Cocos remain independently versioned. Full
Azure acceptance, live delivery-provider operation and other operator-specific
qualification remain separate. The release record identifies the exact
source, final artifacts and successful CI runs.

## v2.0.0-rc.1

- Move the public Go module and imports to the canonical `/v2` path.
- Inject platform-neutral evidence sources and verifiers into aTLS, and move
  Cocos-specific composition to its own nested integration module.
- Add experimental direct SNP and TDX `v0.1.0` modules and harden signed EAT,
  CoRIM, and legacy appraisal compatibility paths.
- Add macOS and Linux release gates for the ASB core, nested modules, Cocos
  development workspace, signed tags, and `GOWORK=off` operation.

- Reject typed-nil replay, trust-source, and attestation implementations as
  missing configuration; built-in replay caches now fail closed on nil
  receivers.
- Require `iat` and verifier-local maximum token lifetimes in both production
  compositions, with bounded clock-skew policy.
- Require a verified mTLS client chain in the protected-change consumer and
  bind its reference outcome record to the accepted identity projection.
- Document `INDETERMINATE` post-acceptance outcomes and authenticated
  reconciliation without blind retry.

This release candidate does not assert production readiness for the SNP or TDX
modules or the Cocos integration. Live hardware qualification is incomplete.

## v1.1.0

- Add an explicit attestation-free `SoftwareOnlyProfile` with a separate
  request type, TLS/action binding helper, replay domain, and fail-closed
  rejection of attestation binders.
- Add live mutually authenticated TLS integration coverage through the
  non-Split-Knowledge protected-change consumer.
- Add a pinned-issuer Azure SEV-SNP Attestation token bridge with exact ASB
  binder challenge, measurement, policy, SVN, debug, migration, key, and
  freshness checks.
- Add optional same-connection Redis/Valkey `WAIT` acknowledgement after a
  successful replay insert.
- Add a two-phase real Redis/Valkey failover qualification command and
  a TLS 1.3 Redis Sentinel primary-failure CI gate.
- Add deployment runbooks for Azure hardware attestation and replay HA while
  keeping live hardware and managed-provider qualification outside the stable
  API claim.

## v1.0.0

- Add the supported Direct-Agent v1 production composition.
- Add role-separated trust and revocation snapshots that fail closed on source
  errors.
- Add signed attestation-result appraisal with exact binder, policy,
  measurement, freshness, and verifier-key checks.
- Add a TLS-only Redis/Valkey SETNX replay adapter with bounded operations.
- Add the protected-change HTTPS consumer and positive/negative E2E tests.
- Define the supported API and compatibility policy.

The v1.0.0 release covers the verifier-side Direct-Agent v1 core and the
documented protected-change deployment profile. It does not make the
experimental draft-06 v2, gateway runtime, inherited Cocos runtime, or
hardware evidence acquisition part of the supported product API.
