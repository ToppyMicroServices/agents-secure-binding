#!/bin/sh
# Copyright (c) 2026 ToppyMicroServices OÜ
# SPDX-License-Identifier: Apache-2.0

set -eu

dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
spec="$dir/ReplayCommit.qnt"

# Keep Apalache's compiler logs outside the source tree.
mkdir -p "$dir/../../build/quint"
cd "$dir/../../build/quint"

quint typecheck "$spec"
quint test "$spec" --backend=typescript
quint verify "$spec" --backend=tlc --apalache-version=0.62.4 \
    --invariants checkedBeforeWrite singleUse committedBeforeReturn noLateReturn noLateReservation

# Exercise the actual nondeterministic step relation as well as the named runs.
# This separate search must find a successful return and a rejected duplicate.
quint verify "$spec" --backend=tlc --apalache-version=0.62.4 --verbosity=1 \
    --observation 'phase.get(1) == "duplicate" and accepted == Set(2)'

spec="$dir/DistributedReplay.qnt"
quint typecheck "$spec"
quint test "$spec" --backend=typescript
quint verify "$spec" --backend=tlc --apalache-version=0.62.4 \
    --invariants confirmedBeforeReturn noOrphanWait retainedMarks singleUseIfRetained \
        readBeforeReturn noClearAfterDisable noAckLossWithBothReplicas

# Check both the qualified failover and the boundary of the guarantee.
quint verify "$spec" --backend=tlc --apalache-version=0.62.4 --verbosity=1 \
    --observation 'required == 1 and primary == 1 and accepted == Set(1) and marks.get(1) == 1 and marks.get(2) == 0 and phase.get(2) == "duplicate"'
quint verify "$spec" --backend=tlc --apalache-version=0.62.4 --verbosity=1 \
    --observation 'required == 1 and accepted == Set(1) and history.lost == Set(1) and marks.get(primary) == 0'

# A Manager update can arrive after its final read and before release.
quint verify "$spec" --backend=tlc --apalache-version=0.62.4 --verbosity=1 \
    --observation 'required == 1 and primary == 0 and trust == "disabled" and history.atDisable == Set(1) and history.returnedAtDisable == Set() and accepted == Set(1)'
