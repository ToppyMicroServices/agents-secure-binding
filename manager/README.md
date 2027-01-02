# Manager Runtime Notes

The Manager runtime is inherited implementation code. It is not the core
Direct-Agent verifier API for this repository.

Product-facing verifier work should start from:

- `pkg/clients`
- `pkg/atls`
- `pkg/atls/identitypolicy`
- `README.md`
- `PUBLICATION_TODO.md`

The Manager package remains useful for runtime experiments around VM launch,
attestation policy, and local service wiring. Do not use this package as a
source of normative profile behavior.

## Configuration

Current product-facing environment names:

| Variable | Purpose | Default |
| --- | --- | --- |
| `MANAGER_LOG_LEVEL` | Manager log level | `info` |
| `ASB_JAEGER_URL` | OTLP/Jaeger endpoint URL | `http://localhost:4318` |
| `ASB_JAEGER_TRACE_RATIO` | Trace sampling ratio | `1.0` |
| `OTEL_EXPORTER_OTLP_TRACES_TIMEOUT` | OTLP/HTTP export budget per trace batch, in milliseconds | `OTEL_EXPORTER_OTLP_TIMEOUT` or `3000` on loopback, `10000` elsewhere |
| `MANAGER_INSTANCE_ID` | Stable instance identifier | generated when empty |
| `MANAGER_STATE_DIR` | Private VM state directory | `/var/lib/agents-secure-binding-manager` |
| `MANAGER_ATTESTATION_POLICY_BINARY_PATH` | Attestation policy helper path | `../../build` |
| `MANAGER_PCR_VALUES` | Expected PCR values | empty |
| `MANAGER_EOS_VERSION` | Expected runtime image version | empty |
| `MANAGER_MAX_VMS` | Maximum managed VM count | `10` |
| `MANAGER_CORIM_SIGNING_KEY` | CoRIM signing key path | empty |

The Manager exports traces asynchronously. With neither timeout set,
localhost and loopback collectors get a three-second batch budget and a
jittered first retry around one second. The v1.48.0 OTLP/HTTP exporter
retries refused connections. The shorter local budget limits waiting but
can drop more batches during an outage. Remote HTTPS keeps the SDK defaults.
An explicit positive timeout uses the SDK retry policy. The trace-specific
value takes precedence over the generic value. An earlier caller deadline
can end a flush sooner.

The Manager rejects unparseable trace URLs, unsupported schemes, missing
collector hosts, explicit destination ports outside 1–65535 and remote
plain HTTP. It also rejects listener setting parse errors and invalid TCP
ports before initializing the service. Listeners can still request an
ephemeral port with zero. A bind failure after initialization stops the
other server and yields a nonzero exit. Startup does not check collector
reachability.

On SIGINT, SIGTERM or SIGABRT, the Manager asks
each server to stop once, closes the service, then gives trace shutdown
a separate five-second deadline even if the export timeout is longer.
This deadline covers only the final trace drain. A collector outage can
lose spans without turning a clean service stop into a failure. Confirm
delivery at the collector when it matters.

Manager gRPC requires mTLS on every bind address, including loopback. Configure
`MANAGER_GRPC_SERVER_CERT`, `MANAGER_GRPC_SERVER_KEY`, and
`MANAGER_GRPC_CLIENT_CA_CERTS` before starting it. All RPCs, reflection, and health
checks use this transport. Only issue certificates from the configured client
CA to operators authorized to manage VMs. Generic runtime servers retain their
existing transport policy. The HTTP listener serves metrics and health and
should remain on loopback unless protected separately.

The service creates VM state with mode `0600` in a directory owned by its user
with mode `0700`. Existing state must meet these ownership and permission checks.
Symlinks in the state path, symlink or hard-linked state files, invalid IDs, and
filenames that disagree with the stored ID are rejected. The opened directory
is pinned for the service lifetime. Use a canonical path without symlink
components; on macOS this means `/private/tmp` or `/private/var` rather than the
`/tmp` or `/var` aliases. The systemd unit creates the default Linux state
directory. For an unprivileged manual run, set `MANAGER_STATE_DIR` to a private
directory owned by the service user.

VM creation records the process identity in the service's private state before
returning success. The Linux Manager requires accessible procfs and kernel
support for pidfds. On restart it matches the boot ID, process start time and
process inode, and keeps the verified process handle for subsequent signals.
A missing identity in an older record or an identity mismatch requires manual
reconciliation. The Manager logs the VM ID and retains the record. Drain
running VMs before upgrading from a release that stores only PIDs.

VMs created with a TTL store an absolute UTC expiry. Restarting the Manager
with a verified surviving VM resumes the remaining time. If the deadline
passed while the Manager was offline, it schedules removal immediately on
recovery.

The legacy `/tmp/agents-secure-binding` directory is no longer loaded. To
migrate, stop the old Manager, reconcile its running VMs and recreate them
under the new Manager. Preserve unverified records separately for investigation.
