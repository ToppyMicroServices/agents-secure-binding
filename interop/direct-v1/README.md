# Direct-Agent v1 compatibility vectors

[SSOT Sections 10–12 and 16–17](../../docs/SSOT.md) define the byte strings,
replay domains and commit order. The fixture in [binding.json](binding.json)
is frozen. It was authored independently with Python's struct, hashlib,
JSON and cryptography Ed25519, using synthetic values and disposable keys.
Only the public keys are retained. The verification clock is fixed to
2023-11-14 22:13:20 UTC. These credentials have no deployment use.

## What to compare

- SP-01. Decode the SPKI and each synthetic 32-byte EKM from hex. The suite
  hash is SHA-256. Use the exact ASCII compact JWS, including both dots and
  the signature, to reconstruct the raw grant digest. The signed proof uses
  the prefixed text digest. The reference input uses the raw 32 bytes.
- The reference role is `client-to-agent` and protocol is `sbaip-jwt-jws-v1`.
  Its task fields in order are `action` (the exact UTF-8 action string)
  and `tenant` (`tenant-01`). The nonce also supplies the attempt field.
  The request hash covers this full framed context.
- Production (`asb.direct-agent.production.v1`) hashes only the action
  for the request. Both production proofs bind the same exporter and
  request. Only the attested proof carries the binder. The separately
  signed appraisal expires after 90 seconds.
- SP-03. Observe the actual key bytes and expiry passed to `MarkUsed`, the
  projected identity and the duplicate rejection. Independent namespaces
  allow the two production paths to use the same logical request.
- SP-04 and SP-07. A changed peer, exporter, nonce, action digest or context
  must fail without a reservation. After signature verification, clear the
  peer hash, exporter hash, request hash, binder, nonce and expiry in turn
  and require the missing-field error. Neither production verifier can
  accept the other proof. The test uses distinct keys for all three roles.

[TestV1ExporterFromPeer](../../pkg/production/binding_test.go) separately
checks the production label and context against the other endpoint of an
in-memory TLS 1.3 connection. The helpers accept no peer-selected label.
The static exporter mismatch represents reuse across connections. The
vectors do not implement session resumption, 0-RTT, hardware appraisal, real
Redis, wall-clock expiry or recovery of an external operation.

## Repeat the comparison

From a full checkout with the Go toolchain for the candidate:

```sh
sh interop/direct-v1/check-releases.sh
```

The script replays the same three tests on the working tree, v1.1.1 and
v2.0.0-rc.3. It extracts the two pinned Git commits in temporary directories
and changes only the import prefix in the copied test. Missing history
fails the run. No test regenerates the fixture from an ASB implementation.

| Implementation | Reference mark | Attested mark | Software-only mark |
| --- | ---: | ---: | ---: |
| v1.1.1 | 120 s | 90 s | 120 s |
| v2.0.0-rc.3 and the candidate | 120 s | 125 s | 125 s |

The proof lasts 120 seconds and the grant 300 seconds from the fixture clock.
Each production role allows 5 seconds of skew. The v1.1.1 attested path also
bounded replay by appraisal expiry. [Change bf70054a](https://github.com/ToppyMicroServices/agents-secure-binding/commit/bf70054a2456d6c1447ebe4c08e5e5880f90fa80)
made retention independent of renewable appraisals and included clock skew.
The two pinned module paths select these explicit historical expectations.
The wire inputs, acceptance, logical key bytes and duplicate rejection must
match across versions. These tests use fresh stores. They do not qualify
upgrading in-flight records, mixed-version failover or rollback.
