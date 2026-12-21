// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

// SSOT §18.1. One immutable prefix, two copies, a fill (1) and two
// independent requests (2, 3). Checks and access serialize with fencing.
module SessionKV {
  type Binding = { channel: int, tenant: int, authority: int, task: int,
                   model: int, prefix: int, generation: int }
  pure val owner = { channel: 1, tenant: 1, authority: 1, task: 1,
                     model: 1, prefix: 1, generation: 1 }
  pure val candidates = Set(owner, { ...owner, channel: 2 }, { ...owner, tenant: 2 },
    { ...owner, authority: 2 }, { ...owner, task: 2 }, { ...owner, model: 2 },
    { ...owner, prefix: 2 }, { ...owner, generation: 2 })
  pure val copies = Set(1, 2)
  pure val deadline = 2
  // Request 2 has a shorter authorization. Request 3 cannot extend the entry.
  pure def expires(i: int): int = if (i == 2) 1 else if (i == 3) 3 else deadline

  var capable: bool
  var now: int
  var stop: str
  var phase: str
  var reserved: Set[int]
  var workers: Set[int]
  var remaining: Set[int]
  var acknowledged: Set[int]

  // Observations never guard transitions. A second use of the same
  // reservation must be detectable even when the first worker finished.
  var seen: { access: Set[int], released: Set[int], invalid: bool,
              foreign: bool, late: bool, receipts: Set[int] }

  action start(c: bool): bool = all {
    capable' = c, now' = 0, stop' = "none", phase' = "empty",
    reserved' = Set(), workers' = Set(), remaining' = Set(), acknowledged' = Set(),
    seen' = { access: Set(), released: Set(), invalid: false,
              foreign: false, late: false, receipts: Set() },
  }

  action init = {
    nondet c = Bool.oneOf()
    start(c)
  }

  // accepted abstracts a current proof, policy and confirmed insert.
  // reserved tracks only the successful admissions used by this entry.
  action dispatch(i: int, key: Binding, accepted: bool): bool = {
    val fill = i == 1
    val allow = capable and accepted and key == owner and not(reserved.contains(i))
      and stop == "none" and now < deadline and now < expires(i)
      and (if (fill) phase == "empty" else phase == "ready")
    all {
      workers' = if (allow) workers.union(Set(i)) else workers,
      reserved' = if (allow) reserved.union(Set(i)) else reserved,
      phase' = if (allow and fill) "filling" else phase,
      remaining' = if (allow and fill) copies else remaining,
      seen' = if (allow) { ...seen, access: seen.access.union(Set(i)),
        invalid: seen.invalid or not(accepted) or seen.access.contains(i)
          or (not(fill) and not(seen.released.contains(1))),
        foreign: seen.foreign or key != owner,
        late: seen.late or stop != "none" or now >= deadline or now >= expires(i) }
        else seen,
      capable' = capable, now' = now, stop' = stop, acknowledged' = acknowledged,
    }
  }

  // An in-flight worker can finish after a fence. Drain it without
  // publishing its entry or releasing its derived output.
  action finish(i: int): bool = {
    val publish = stop == "none" and now < deadline and now < expires(i)
    all {
      workers.contains(i),
      workers' = workers.exclude(Set(i)),
      phase' = if (publish and i == 1) "ready" else phase,
      seen' = if (publish) { ...seen, released: seen.released.union(Set(i)),
        late: seen.late or stop != "none" or now >= deadline or now >= expires(i) }
        else seen,
      capable' = capable, now' = now, stop' = stop, reserved' = reserved,
      remaining' = remaining, acknowledged' = acknowledged,
    }
  }

  // A restart preserves the outstanding cleanup obligation and replay
  // history. A clock tick at equality fences in the same transition.
  action advance(reason: str): bool = {
    val nextTime = if (reason == "tick") now + 1 else now
    val fence = reason != "tick" or nextTime >= deadline
    all {
      stop == "none",
      now' = nextTime,
      stop' = if (reason != "tick") reason else if (fence) "expired" else stop,
      phase' = if (fence and phase != "empty") "pending" else phase,
      capable' = capable, workers' = workers, reserved' = reserved,
      remaining' = remaining, acknowledged' = acknowledged, seen' = seen,
    }
  }

  // Local control checks the caller and resolves the target independently.
  // Retrying a purge cannot change the original fence or reset cleanup.
  action purge(channel: int, authorized: bool): bool = {
    if (authorized and channel == owner.channel and stop == "none")
      advance("purge")
    else all {
      capable' = capable, now' = now, stop' = stop, phase' = phase,
      reserved' = reserved, workers' = workers, remaining' = remaining,
      acknowledged' = acknowledged, seen' = seen,
    }
  }

  // Erasing a copy and receiving evidence are separate effects. A retry
  // can confirm an already erased copy. A different generation cannot.
  action erase(copy: int, reply: str): bool = {
    val ok = reply == "matched"
    val acks = if (ok) acknowledged.union(Set(copy)) else acknowledged
    all {
      phase == "pending", workers == Set(),
      remaining' = if (ok or reply == "lost") remaining.exclude(Set(copy)) else remaining,
      acknowledged' = acks,
      phase' = if (acks == copies) "destroyed" else phase,
      seen' = if (reply == "matched") { ...seen, receipts: seen.receipts.union(Set(copy)) }
        else seen,
      capable' = capable, now' = now, stop' = stop, workers' = workers, reserved' = reserved,
    }
  }

  action step = any {
    { nondet i = Set(1, 2, 3).oneOf()
      nondet key = candidates.oneOf()
      nondet accepted = Bool.oneOf()
      dispatch(i, key, accepted) },
    { nondet i = Set(1, 2, 3).oneOf()
      finish(i) },
    { nondet reason = Set("tick", "close", "revoke", "restart").oneOf()
      advance(reason) },
    { nondet channel = Set(1, 2).oneOf()
      nondet authorized = Bool.oneOf()
      purge(channel, authorized) },
    { nondet copy = copies.oneOf()
      nondet reply = Set("matched", "lost", "stale", "failed").oneOf()
      erase(copy, reply) },
  }

  val qualified = capable or seen.access == Set()
  val isolated = not(seen.foreign)
  val freshDecision = not(seen.invalid) and seen.access == reserved
    and seen.released.subseteq(reserved)
  val boundedUse = not(seen.late) and (now >= deadline implies stop == "expired")
  val fenced = stop != "none" implies Set("empty", "pending", "destroyed").contains(phase)
  val drained = workers == Set() or remaining == copies
  val confirmedDestruction = acknowledged == seen.receipts and
    (phase == "destroyed" implies (stop != "none" and workers == Set()
      and remaining == Set() and seen.receipts == copies))

  action fill = dispatch(1, owner, true)
  run ready = start(true).then(fill).then(finish(1))

  run reuseTest = ready.then(dispatch(2, owner, true)).then(dispatch(3, owner, true))
    .then(finish(3)).then(finish(2)).expect(seen.released == Set(1, 2, 3))

  run unsupportedTest = start(false).then(fill).expect(phase == "empty" and reserved == Set())
  run unconfirmedTest = start(true).then(dispatch(1, owner, false))
    .expect(phase == "empty").then(fill).then(finish(1)).then(dispatch(2, owner, false))
    .expect(seen.access == Set(1))

  run isolationTest = ready.then(dispatch(2, { ...owner, channel: 2 }, true))
    .then(dispatch(2, { ...owner, tenant: 2 }, true))
    .then(dispatch(2, { ...owner, authority: 2 }, true))
    .then(dispatch(2, { ...owner, task: 2 }, true))
    .then(dispatch(2, { ...owner, model: 2 }, true))
    .then(dispatch(2, { ...owner, prefix: 2 }, true))
    .then(dispatch(2, { ...owner, generation: 2 }, true))
    .expect(seen.access == Set(1) and workers == Set())

  run replayTest = ready.then(dispatch(2, owner, true)).then(finish(2))
    .then(dispatch(2, owner, true)).expect(workers == Set() and freshDecision)

  run shorterAssertionTest = ready.then(dispatch(2, owner, true)).then(advance("tick"))
    .then(finish(2)).expect(seen.released == Set(1) and phase == "ready")

  run exactDeadlineTest = ready.then(advance("tick")).then(dispatch(3, owner, true))
    .then(advance("tick")).then(finish(3)).expect(phase == "pending" and seen.released == Set(1))

  run lateFillTest = start(true).then(fill).then(advance("close")).then(finish(1))
    .expect(phase == "pending" and seen.released == Set())

  run revokeTest = ready.then(dispatch(2, owner, true)).then(advance("revoke"))
    .then(dispatch(3, owner, true)).then(finish(2))
    .expect(seen.access == Set(1, 2) and seen.released == Set(1))

  run manualPurgeTest = ready.then(purge(2, true)).then(purge(1, false))
    .expect(phase == "ready" and stop == "none")
    .then(dispatch(2, owner, true)).then(purge(1, true)).then(finish(2))
    .expect(phase == "pending" and seen.released == Set(1))
    .then(erase(1, "matched")).then(purge(1, true)).then(erase(2, "stale"))
    .expect(phase == "pending" and remaining == Set(2) and acknowledged == Set(1))
    .then(erase(2, "matched")).then(purge(1, true))
    .expect(phase == "destroyed" and reserved == Set(1, 2))

  run recoverTest = ready.then(advance("restart")).then(erase(1, "failed"))
    .expect(remaining == copies).then(erase(1, "lost")).then(erase(2, "matched"))
    .then(erase(1, "stale")).expect(phase == "pending" and acknowledged == Set(2))
    .then(erase(1, "matched")).then(dispatch(2, owner, true))
    .expect(phase == "destroyed" and remaining == Set() and reserved == Set(1))
}
