#!/bin/sh
# Copyright (c) 2026 ToppyMicroServices OÜ
# SPDX-License-Identifier: Apache-2.0

set -eu

dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
output=$(tamarin-prover --quit-on-warning --stop-on-trace=SEQDFS --prove \
    "$dir/direct_acceptance.spthy" +RTS -N2 -RTS 2>&1) || {
    printf '%s\n' "$output" >&2
    exit 1
}

# Tamarin can exit successfully with incomplete or falsified lemmas.
# Require the expected quantifier for every obligation in the final summary.
printf '%s\n' "$output" | awk '
    BEGIN {
        expected["acceptance_has_exact_provenance"] = "(all-traces):"
        expected["nonce_single_commit_within_namespace"] = "(all-traces):"
        expected["nonce_single_use_within_namespace"] = "(all-traces):"
        expected["honest_acceptance"] = "(exists-trace):"
        expected["concurrent_checks_before_commit"] = "(exists-trace):"
        expected["two_distinct_tasks_on_same_channel"] = "(exists-trace):"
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
