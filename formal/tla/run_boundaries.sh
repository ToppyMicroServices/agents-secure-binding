#!/bin/sh
# Copyright (c) 2026 ToppyMicroServices OÜ
# SPDX-License-Identifier: Apache-2.0
set -eu

base=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
jar=${TLA2TOOLS_JAR:?Set TLA2TOOLS_JAR to the verified TLC 2.19 jar}
java_bin=${JAVA_BIN:-java}
case "$jar" in /*) ;; *) jar=$PWD/$jar ;; esac
case "$java_bin" in /*) ;; */*) java_bin=$PWD/$java_bin ;; esac
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
if [ -n "${TLC_REPORT_DIR:-}" ]; then
    mkdir -p "$TLC_REPORT_DIR"
    TLC_REPORT_DIR=$(cd "$TLC_REPORT_DIR" && pwd)
fi
cd "$work"
iteration=0

# Exhaustive checks and deliberately false properties use separate configs.
# Match both the TLC exit code and the result. A syntax error, timeout, or
# unrelated failed invariant cannot satisfy a reachability check.
run_tlc() {
    # TLC's default timestamp directory collides on short consecutive runs.
    iteration=$((iteration + 1))
    code=0
    "$java_bin" -XX:+UseParallelGC -cp "$jar" tlc2.TLC -workers 1 \
        -metadir "$work/states-$iteration" -config "$1.cfg" "$model.tla" >tlc.log 2>&1 || code=$?
    if [ -n "${TLC_REPORT_DIR:-}" ]; then
        cp tlc.log "$TLC_REPORT_DIR/$iteration-$model-$1.log"
        cp "$1.cfg" "$TLC_REPORT_DIR/$iteration-$model-$1.cfg"
    fi
    if [ "$code" != "$2" ] || ! grep -Fq "$3" tlc.log; then
        cat tlc.log >&2
        echo "$model/$1: expected exit $2 and $3" >&2
        exit 1
    fi
}

start_model() {
    model=$1
    cp "$base/$model.tla" "$base/$model"*.cfg .
    awk '/^[[:alnum:]_]+Invariant[[:space:]]*==/ {print $1}' "$model.tla" | sort > defined
    awk '$1 == "INVARIANT" {print $2}' "$model.cfg" | sort > enabled
    diff -u defined enabled
}

check_graph() {
    name=$1
    states=$2
    shift 2
    # Pin the entire set of checks, including liveness under the selected spec.
    awk '$1 == "INVARIANT" || $1 == "PROPERTY" || $1 == "SPECIFICATION" {print $2}' "$name.cfg" | sort > enabled
    printf '%s\n' "$@" | sort > expected
    diff -u expected enabled
    run_tlc "$name" 0 'Model checking completed. No error has been found.'
    grep -F " $states distinct states found, 0 states left on queue." tlc.log > summary
    echo "$name: $(tail -1 summary)"
}

refute() {
    grep -Fxq "INVARIANT $2" "$1.cfg"
    run_tlc "$1" 12 "Error: Invariant $2 is violated."
    echo "$model: witnessed violation of $2 as expected ($1)"
}

probe() {
    # Replace the properties, retaining the exact same transition relation.
    sed '/^INVARIANT /d; /^PROPERTY /d' "$model.cfg" > probe.cfg
    echo "INVARIANT $1" >> probe.cfg
    refute probe "$1"
}

temporal_counterexample() {
    # TLC 2.19 does not include the temporal property name in its diagnostic.
    test "$(awk '$1 == "PROPERTY" {print $2}' "$1.cfg")" = "$2"
    run_tlc "$1" 13 'Error: Temporal properties were violated.'
    grep -Fq "$3" tlc.log || { cat tlc.log >&2; exit 1; }
    echo "$model: witnessed failure of $2 as expected ($1)"
}

start_model ReplayRecovery
check_graph ReplayRecovery 8448 Spec TypeInvariant QuarantineInvariant SingleUseInvariant QuorumRetentionInvariant
check_graph ReplayRecoveryDurable 4992 Spec TypeInvariant QuarantineInvariant SingleUseInvariant QuorumRetentionInvariant NoMarkLoss
refute ReplayRecoveryLoss NoMarkLoss
refute ReplayRecoveryUnsafe SingleUseInvariant
refute ReplayRecoveryWitness NoRecoveryWitness

start_model RevocationVisibility
check_graph RevocationVisibility 1976 FairSpec TypeInvariant LocalCutoffInvariant OnlineReadInvariant SerializedDecisionInvariant AfterStableRecovery
probe InstantVisibility
probe NoDivergence
probe OnlineDecisionCutoff
probe NoSerializedSuccess
sed 's/^PROPERTY AfterStableRecovery$/PROPERTY EvenWithoutContact/' "$model.cfg" > partition.cfg
temporal_counterexample partition EvenWithoutContact 'revoked = TRUE'

start_model ExternalEffect
check_graph ExternalEffect 8 FairSpec TypeInvariant OutcomeInvariant NoDuplicateInvariant SingleCallInvariant AppliedIsRecovered
check_graph ExternalEffectAtomic 11 FairSpec TypeInvariant OutcomeInvariant NoDuplicateInvariant EventuallyApplied EventuallyConfirmed
temporal_counterexample ExternalEffectMissing EventuallyApplied 'journal = "UNKNOWN"'
temporal_counterexample ExternalEffectWeak EventuallyApplied 'Back to state'
refute ExternalEffectDuplicate NoDuplicateInvariant
refute ExternalEffectRedelivery NoRecoveredRedelivery

start_model CoordinationChain
check_graph CoordinationChain 3690 Spec ParentResponsibilityInvariant AtomicDelegationInvariant AttenuationInvariant \
    AttributionInvariant LocalEligibilityInvariant ReplayInvariant BoundInputsInvariant RecoveryInvariant
probe NoRecovery
probe NoLateDenial
probe NoExpansionDenial
probe NoHolderConflict
probe NoRouteConflict
