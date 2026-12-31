# GCP H100 quota access from GitHub Actions

The `GCP H100 read-only` workflow checks whether ASB can use GitHub OIDC to read
two Compute Engine quota descriptors in one Google Cloud project. It uses
direct Workload Identity Federation (WIF). No service account, stored cloud
key, resource creation, quota adjustment or billing approval is part of this
workflow.

## Acceptance criteria

- PRs that touch this check run only synthetic offline tests. Only a manual run
  of this workflow from the protected ASB main branch can reach the environment
  and request an ID token. Other refs, forks and missing configuration cannot
  produce a successful live check.
- The live job exchanges the GitHub token through the designated Google provider.
  It uses the resulting short-lived token only for two HTTPS GETs on
  `cloudquotas.googleapis.com`. It requests metadata only for
  `GPUS-ALL-REGIONS-per-project` and
  `PREEMPTIBLE-NVIDIA-H100-GPUS-per-project-region`.
- Success requires both responses to identify the configured project, service,
  quota ID, project container and expected dimensions. A zero limit is compatible
  with successful access. Redirects, partial or malformed responses, errors and
  wrong identities fail the probe. Its output contains no raw errors, account
  identifiers, quota amounts, response bodies or credentials.
- Only a completed, successful **Read both Google quota descriptors** job on
  the reviewed revision with the two-read success marker counts. A green
  offline job, skipped live job or successful token exchange alone is insufficient.

Even a successful check leaves regional capacity, available quota, acceptance
of a quota request, tax and credit coverage, actual hardware behavior and
cleanup unverified. Check project-wide GPU availability and the H100 allocation
in `us-central1` separately before any allocation.
