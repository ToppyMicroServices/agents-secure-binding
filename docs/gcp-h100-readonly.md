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
   project too. The two-resource restriction is enforced by the reviewed code.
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

After review and inclusion on the default branch, dispatch **GCP H100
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

- [Google deployment pipeline federation](https://docs.cloud.google.com/iam/docs/workload-identity-federation-with-deployment-pipelines)
- [GitHub OIDC claims](https://docs.github.com/en/actions/reference/security/oidc)
- [Cloud Quotas read permissions](https://docs.cloud.google.com/docs/quotas/permissions)
- [Quota project permissions](https://docs.cloud.google.com/docs/quotas/set-quota-project)
- [H100 Confidential VM quota requirements](https://docs.cloud.google.com/confidential-computing/confidential-vm/quotas)
