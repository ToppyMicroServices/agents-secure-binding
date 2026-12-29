#!/bin/sh
# Copyright (c) 2026 ToppyMicroServices OÜ
# SPDX-License-Identifier: Apache-2.0

set -eu

dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)

check_theory() {
    # Allow for CPU contention during message derivation. Zero disables
    # this check. Keep it enabled and treat every warning as a failure.
    output=$(tamarin-prover --quit-on-warning --derivcheck-timeout=60 --stop-on-trace=SEQDFS --prove \
        "$dir/$1" +RTS -N2 -RTS 2>&1) || {
        printf '%s\n' "$output" >&2
        exit 1
    }

    # Tamarin can exit successfully with incomplete or falsified lemmas.
    # Require the expected quantifier for every obligation in this summary.
    printf '%s\n' "$output" | awk -v universal="$2" -v witnesses="$3" '
    BEGIN {
        count = split(universal, names)
        for (i = 1; i <= count; i++) expected[names[i]] = "(all-traces):"
        count = split(witnesses, names)
        for (i = 1; i <= count; i++) expected[names[i]] = "(exists-trace):"
    }
    /^summary of summaries:/ { summary = 1 }
    summary { print }
    summary && ($2 == "(all-traces):" || $2 == "(exists-trace):") {
        if ($2 != expected[$1] || $3 != "verified" || seen[$1]) failed = 1
        else seen[$1] = 1
    }
    END {
        for (lemma in expected) {
            if (!seen[lemma]) {
                print "Missing or unverified lemma: " lemma > "/dev/stderr"
                failed = 1
            }
        }
        exit failed
    }
    '
}

check_theory direct_acceptance.spthy \
    "acceptance_has_exact_provenance nonce_single_commit_within_namespace nonce_single_use_within_namespace" \
    "honest_acceptance concurrent_checks_before_commit two_distinct_tasks_on_same_channel"

check_theory key_exposure.spthy \
    "independent_role_secrets grant_origin_until_manager_exposure proof_origin_until_agent_exposure \
     result_origin_until_attester_exposure acceptance_requires_confirmation_and_refresh \
     attested_return_requires_appraisal_and_refresh no_refresh_after_local_disable lost_reply_precludes_acceptance" \
    "honest_software_return honest_attested_return exposure_before_notice copied_without_reply \
     manager_notice_during_commit agent_notice_during_commit attester_notice_during_commit notice_after_own_read"

check_theory routed_delegation.spthy \
    "delegation_has_both_hops child_requires_exact_permit one_child_per_parent_revision" \
    "honest_delegation authenticated_expansion_reaches_policy"

check_theory session_kv.spthy \
    "application_has_exact_authorization authorization_is_one_shot fill_publication_has_exact_admission \
     reuse_access_has_exact_fill reuse_release_has_exact_admission no_access_or_release_after_fence purge_closes_session \
     confirmation_has_exact_destruction completion_is_one_shot" \
    "fill_and_distinct_reuse authorized_purge_completes purge_fences_unpublished_fill fresh_channels_and_generations"

check_theory composite_attestation.spthy \
    "appraisal_has_both_reports input_requires_appraisal submission_matches_input release_matches_execution \
     one_submission_per_attempt no_use_after_fence guarded_release_requires_both_confirmations" \
    "honest_inference fresh_session_after_reset fence_after_completion same_challenge_different_peer \
     honest_guarded_release fenced_during_readback"
