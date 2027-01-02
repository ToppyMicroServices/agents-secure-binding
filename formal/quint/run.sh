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

spec="$dir/SessionKV.qnt"
quint typecheck "$spec"
quint test "$spec" --backend=typescript
quint verify "$spec" --backend=tlc --apalache-version=0.62.4 \
    --invariants qualified isolated freshDecision boundedUse fenced drained confirmedDestruction

# Reach reuse, then a manual purge with one unreleased request, through step.
quint verify "$spec" --backend=tlc --apalache-version=0.62.4 --verbosity=1 \
    --observation 'stop == "purge" and phase == "destroyed" and seen.access == Set(1, 2, 3) and seen.released == Set(1, 2)'
quint verify "$spec" --backend=tlc --apalache-version=0.62.4 --verbosity=1 \
    --observation 'stop == "expired" and phase == "pending" and workers == Set(3) and seen.released == Set(1)'

spec="$dir/SessionPurge.qnt"
quint typecheck "$spec"
quint test "$spec" --backend=typescript
quint verify "$spec" --backend=tlc --apalache-version=0.62.4 \
    --invariants isolatedPurge closedInventory completePurge unverifiedInventoryStaysPending
quint verify "$spec" --backend=tlc --apalache-version=0.62.4 --verbosity=1 \
    --observation 'status == "confirmed" and confirmed == Set(first, second) and inventory == Set(neighbor)'
quint verify "$spec" --backend=tlc --apalache-version=0.62.4 --verbosity=1 \
    --observation 'status == "pending" and not(verified) and atPurge == Set()'
quint verify "$spec" --backend=tlc --apalache-version=0.62.4 --verbosity=1 \
    --observation 'status == "confirmed" and verified and atPurge == Set()'

spec="$dir/KVHandoff.qnt"
quint typecheck "$spec"
quint test "$spec" --backend=typescript
quint verify "$spec" --backend=tlc --apalache-version=0.62.4 \
    --invariants strictIsolation soleOwner oneMove validAccess boundedRetention stopWins exactCleanup

# Reach a released result and confirmed cleanup, then independently
# reach purge during source drain and during an active successor read.
quint verify "$spec" --backend=tlc --apalache-version=0.62.4 --verbosity=1 \
    --observation 's.phase == "destroyed" and s.stop == "purge" and seen.released == Set(2) and s.now > s.window'
quint verify "$spec" --backend=tlc --apalache-version=0.62.4 --verbosity=1 \
    --observation 's.stop == "purge" and s.candidate == 3 and s.generation == 1 and s.worker == 1'
quint verify "$spec" --backend=tlc --apalache-version=0.62.4 --verbosity=1 \
    --observation 's.stop == "purge" and s.generation == 2 and s.worker == 3 and seen.released == Set()'

spec="$dir/CompositeAttestation.qnt"
quint typecheck "$spec"
quint test "$spec" --backend=typescript
quint verify "$spec" --backend=tlc --apalache-version=0.62.4 \
    --invariants bothAppraised exactTarget noLateUse oneShot ordered

# Reach two successful releases, then independently reach the first
# deadline with one request still in flight and the other released.
quint verify "$spec" --backend=tlc --apalache-version=0.62.4 --verbosity=1 \
    --observation 'seen.released == Set(1, 2)'
quint verify "$spec" --backend=tlc --apalache-version=0.62.4 --verbosity=1 \
    --observation 'now == 1 and phase.get(1) == "running" and seen.submitted == Set(1, 2) and seen.released == Set(2)'

spec="$dir/LlamaCleanup.qnt"
quint typecheck "$spec"
quint test "$spec" --backend=typescript
quint verify "$spec" --backend=tlc --apalache-version=0.62.4 \
    --invariants oneAttempt executed verifiedRelease
quint verify "$spec" --backend=tlc --apalache-version=0.62.4 --verbosity=1 \
    --observation 'seen.releases == 1'
quint verify "$spec" --backend=tlc --apalache-version=0.62.4 --verbosity=1 \
    --observation 'seen.zero and fenced and seen.releases == 0'

# Explicitly close the finite two-computation lifecycle under every input.
spec="$dir/CocosIngress.qnt"
quint typecheck "$spec"
quint test "$spec" --backend=typescript --seed=0x09

# Check bounded admission, the in-flight RPC and the runner shutdown gate.
spec="$dir/CocosRunnerQueue.qnt"
quint typecheck "$spec"
quint test "$spec" --backend=typescript --seed=0x09

# Check the stop reply, old diagnostic and first immediate requests.
spec="$dir/CocosLifecycle.qnt"
quint typecheck "$spec"
quint test "$spec" --backend=typescript --seed=0x09

# Distinguish a closed producer from an unfinished local output copy.
spec="$dir/CocosOutput.qnt"
quint typecheck "$spec"
quint test "$spec" --backend=typescript --seed=0x09
