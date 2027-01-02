# GCP H100 quota access from GitHub Actions

The default mode checks whether ASB can read two Compute Engine quota
descriptors in one Google Cloud project. An opt-in mode also reads the
corresponding limit indicators and two named quota requests. Both modes use
GitHub OIDC and direct Workload Identity Federation (WIF). Neither mode needs
a service account or a stored cloud key. Neither creates resources, changes
quotas or approves billing.

## Acceptance criteria

- Pull requests run offline tests only. Both live modes require a manual
  dispatch from the protected ASB main branch and the dedicated environment.
  The private mode additionally checks the original GitHub account ID of
  [the verified dispatch](https://github.com/ToppyMicroServices/agents-secure-binding/actions/runs/52958518409)
  and requires a first attempt by that account. A different operator requires
  a reviewed workflow change. No job uses the Gemini workflow or its identity.
- The default mode uses the short-lived Google token only for two HTTPS GETs
  on `cloudquotas.googleapis.com`. It requests metadata for
  `GPUS-ALL-REGIONS-per-project` and
  `PREEMPTIBLE-NVIDIA-H100-GPUS-per-project-region`. Both responses must
  match the project, service, quota ID, project container and dimensions.
- Both modes reject redirects, truncated responses, repeated JSON keys and
  mismatched identities. An error cannot return a partially successful report.
  Public logs must exclude plaintext decisions, quota amounts, contact data,
  service responses, credentials and raw errors.
- Check the exact workflow, event, head SHA, run ID, attempt and successful
  **Read both Google quota descriptors** job. A skipped job, token exchange
  or offline success alone is insufficient. Require the marker for the
  selected mode.

## Trust configuration

Use a dedicated Google Cloud project or an approved existing project. An
authorized administrator must configure trust once. Verify the numeric project
identifier with `gcloud projects describe "$PROJECT_ID" --format='value(projectNumber)'`.
Keep account-specific configuration out of commits and public logs.

1. Verify that IAM, Security Token Service, Resource Manager and Cloud Quotas
   are available. Create a dedicated global pool `asb-github-ro` and a single
   OIDC provider `github` in that project. Use issuer
   `https://token.actions.githubusercontent.com` and Google's default provider
   audience. Map `google.subject=assertion.sub,attribute.repository_id=assertion.repository_id`.
   Apply this provider condition, including the exact workflow path.

   ```cel
   assertion.repository_owner_id == '216722720' &&
   assertion.repository_id == '1277741347' &&
   assertion.ref == 'refs/heads/main' &&
   assertion.event_name == 'workflow_dispatch' &&
   assertion.environment == 'gcp-h100-readonly' &&
   assertion.runner_environment == 'github-hosted' &&
   assertion.workflow_ref == 'ToppyMicroServices/agents-secure-binding/.github/workflows/gcp-h100-readonly.yaml@refs/heads/main'
   ```

2. Grant only a project custom role containing `cloudquotas.quotas.get` and
   `serviceusage.services.use` to the following principal set. Replace
   `PROJECT_NUMBER` with the numeric ID in both the pool and the target project.
   The second permission lets the probe identify the same quota project in
   `X-Goog-User-Project`. The first permits reading other quota metadata in the
   project too. The reviewed code restricts reads to the two descriptors and, only on
   request, their two named preferences.
   Inspect existing and inherited grants. Keep the pool exclusive to this
   provider because principal sets apply across the pool.

   ```text
   principalSet://iam.googleapis.com/projects/PROJECT_NUMBER/locations/global/workloadIdentityPools/asb-github-ro/attribute.repository_id/1277741347
   ```

3. Configure a GitHub environment named `gcp-h100-readonly` with a deployment
   branch rule for `main` only. Store the numeric project ID as its environment
   secret `ASB_GCP_PROJECT_NUMBER` to mask it in public logs. Do not add a
   credential file, service account key, or repository-wide fallback. Retain
   branch protection and restrict who can approve changes to this workflow
   and its probe.
4. To revoke access, disable the dedicated provider and remove that principal's
   project role binding. Check for outstanding short-lived access and remove the
   environment configuration when it is no longer used.

## Verification

Run the offline checks from the repository root.

```sh
python3 -I -B -S scripts/test_check_gcp_h100.py -v
actionlint .github/workflows/gcp-h100-readonly.yaml
```

For a metadata check after inclusion on the default branch, dispatch **GCP H100
read-only** on `main` from the Actions tab. Alternatively, use this command
with GitHub CLI access to the ASB repository.

```sh
gh workflow run gcp-h100-readonly.yaml --repo ToppyMicroServices/agents-secure-binding --ref main
```

Match the run's event, head SHA and job conclusions. Require the exact output
`GCP read-only: 2/2 quota descriptors verified. Capacity and billing unchecked.`
The job uses the pinned auth action's direct `auth_token` output. It deliberately
omits the optional project ID output and credential file. A project ID inference
warning from the auth action can occur. The two authenticated reads decide
whether access worked. Never enable debug logging to investigate token issues.

For an authorization failure check the subject mapping, provider condition,
audience, allowed branch, role and enabled APIs. For an unexpected descriptor
check the canonical quota IDs and dimensions in an authorized console session.
Keep quota changes and any paid compute deployment separate from this check.

## Private status of the two H100 requests

Use this only for the two fixed request IDs below. The quota project and
provider stay unchanged. Leave `status_public_key` empty for the original
two-read check. A one-time **public** key selects the extended check.

The same two descriptor GETs now include the effective limit fields. Two
additional, narrowly selected [preference GETs](https://docs.cloud.google.com/docs/quotas/reference/rest/v1/projects.locations.quotaPreferences/get)
use the existing `cloudquotas.quotas.get` permission. There is no list or
mutation call. Read the two entries in this order.

1. `asb-gpu-global-one` for the global GPU limit.
2. `asb-h100-us-central1-one` for the preemptible H100 limit in `us-central1`.

Run the following in a private Bash session with GitHub CLI and OpenSSL 3
after reviewing the current protected revision. Keep the temporary directory
until the readback is complete. Do not pass the private key to GitHub.

```sh
umask 077
work=$(mktemp -d)
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$work/private.pem"
recipient=$(openssl pkey -in "$work/private.pem" -pubout -outform DER | openssl base64 -A)
gh workflow run gcp-h100-readonly.yaml --repo ToppyMicroServices/agents-secure-binding \
  --ref main -f status_public_key="$recipient"
```

The job prints one fixed-length RSA-OAEP ciphertext with SHA-256 and MGF1
SHA-256. Treat the public recipient key and ciphertext as public. Read only
the single `ASB_H100_SEALED=` value in the verified GitHub job log. Save the
512 base64 characters after the equals sign to `$work/status.b64` locally.
Decrypt it on the same trusted computer.

```sh
openssl base64 -d -A -in "$work/status.b64" |
  openssl pkeyutl -decrypt -inkey "$work/private.pem" -pkeyopt rsa_padding_mode:oaep \
    -pkeyopt rsa_oaep_md:sha256 -pkeyopt rsa_mgf1_md:sha256
```

Require a JSON array of `["h100-v1", run_id, head_sha, global_pair, regional_pair]`.
Check the run ID and head SHA strings against the reviewed GitHub run.
Encryption provides confidentiality. Use the trusted job log to establish
the source. Discard the single-use key and temporary files after checking.

Each pair contains the request and effective limit indicators, in that order.

- `PENDING` takes precedence over an earlier grant. `GRANTED` and `NOT_GRANTED`
  require explicit granted values of one and zero respectively, for a target
  of one. `NO_RECORD` means that GET returned 404 for this exact name. Other
  requests could exist. Do not resubmit based on this marker.
- `ZERO` or `POSITIVE` requires an explicit [current value](https://docs.cloud.google.com/docs/quotas/reference/rest/v1/folders.locations.services.quotaInfos#QuotaDetails)
  in the applicable scope. A regional row takes precedence over a shared
  default. Missing values, ambiguous rows and a rollout produce `UNKNOWN`.
  Approval can precede a change in the effective limit. The reads are separate
  snapshots.

None of these values measures free capacity, usage, credit coverage, tax,
hardware behavior or cleanup. Check those separately before making any
allocation decision.

## References

- [Google deployment pipeline federation](https://docs.cloud.google.com/iam/docs/workload-identity-federation-with-deployment-pipelines)
- [GitHub OIDC claims](https://docs.github.com/en/actions/reference/security/oidc)
- [Cloud Quotas read permissions](https://docs.cloud.google.com/docs/quotas/permissions)
- [Quota project permissions](https://docs.cloud.google.com/docs/quotas/set-quota-project)
- [H100 Confidential VM quota requirements](https://docs.cloud.google.com/confidential-computing/confidential-vm/quotas)
