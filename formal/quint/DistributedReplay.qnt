// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

// Production Direct-Agent v1, one replay tuple during retention.
// Two clients share a TLS endpoint for primary 0 and replicas 1 and 2.
// Each nonzero mark records which attempt won SET NX on that node.
// Only one primary can serve writes. A promotion disconnects its predecessor.
module DistributedReplay {
  pure val attempts = Set(1, 2)
  pure val replicas = Set(1, 2)
  pure val nodes = Set(0, 1, 2)
  var required: int
  var primary: int
  var marks: int -> int
  var phase: int -> str
  var trust: str

  // Observations never guard a transition. Confirmation requires a delivered
  // SET reply and, if configured, enough copies for the same connection's WAIT.
  var history: { confirmed: Set[int], lost: Set[int], cleared: Set[int],
                 atDisable: Set[int], returnedAtDisable: Set[int] }

  val accepted = attempts.filter(i => phase.get(i) == "accepted")
  // The Manager is the observed role. Later checks are assumed to
  // succeed. Record successful reads independently of the return phase.
  val cleared = history.cleared
  val followers = replicas.exclude(Set(primary))

  action start(threshold: int): bool = all {
    required' = threshold,
    primary' = 0,
    marks' = nodes.mapBy(_ => 0),
    phase' = attempts.mapBy(_ => "new"),
    trust' = "trusted",
    history' = { confirmed: Set(), lost: Set(), cleared: Set(),
                 atDisable: Set(), returnedAtDisable: Set() },
  }

  action init = {
    nondet threshold = Set(0, 1, 2).oneOf()
    start(threshold)
  }

  // Both requests carry valid tokens. Exposure alone is invisible to a
  // verifier. Disablement means the selected role's source reports it.
  action prepare(i: int): bool = all {
    phase.get(i) == "new",
    phase' = phase.set(i, if (trust == "disabled") "denied" else "ready"),
    required' = required,
    primary' = primary, marks' = marks, trust' = trust, history' = history,
  }

  action insert(i: int, reply: str): bool = {
    val empty = marks.get(primary) == 0
    all {
      phase.get(i) == "ready",
      marks' = if (empty and reply != "unavailable") marks.set(primary, i) else marks,
      phase' = phase.set(i,
        if (reply == "unavailable") "unavailable"
        else if (reply == "lost") "disconnected"
        else if (not(empty)) "duplicate"
        else if (required == 0) "reserved"
        else "waiting"),
      history' = if (empty and reply == "ok" and required == 0)
        { ...history, confirmed: history.confirmed.union(Set(i)) } else history,
      primary' = primary, trust' = trust, required' = required,
    }
  }

  action replicate(n: int): bool = all {
    followers.contains(n),
    marks.get(primary) != 0,
    marks.get(n) != marks.get(primary),
    marks' = marks.set(n, marks.get(primary)),
    required' = required,
    primary' = primary, phase' = phase, trust' = trust, history' = history,
  }

  action waitReply(i: int, delivered: bool): bool = {
    val enough = followers.filter(n => marks.get(n) == marks.get(primary)).size() >= required
    val copies = nodes.filter(n => marks.get(n) == i)
    val confirmed = delivered and marks.get(primary) == i and copies.size() >= required + 1
    all {
      phase.get(i) == "waiting",
      phase' = phase.set(i,
        if (not(delivered)) "disconnected"
        else if (not(enough)) "short"
        else "reserved"),
      history' = if (confirmed) { ...history, confirmed: history.confirmed.union(Set(i)) } else history,
      primary' = primary, marks' = marks, trust' = trust, required' = required,
    }
  }

  // Model a single failure and election, including an unsynchronized target.
  // Pending WAITs cannot move to a new connection. Previously delivered
  // replies are final, even if the election loses the corresponding mark.
  action promote(n: int): bool = all {
    primary == 0,
    primary' = n,
    required' = required,
    marks' = marks.set(0, 0),
    phase' = attempts.mapBy(i => if (phase.get(i) == "waiting") "disconnected" else phase.get(i)),
    history' = { ...history, lost: history.confirmed.filter(i => marks.get(n) != i) },
    trust' = trust,
  }

  action expose = all {
    trust == "trusted",
    trust' = "exposed",
    required' = required,
    primary' = primary, marks' = marks, phase' = phase, history' = history,
  }

  action disable = all {
    trust != "disabled",
    trust' = "disabled",
    required' = required,
    history' = { ...history, atDisable: cleared, returnedAtDisable: accepted },
    primary' = primary, marks' = marks, phase' = phase,
  }

  // Final read of the Manager snapshot.
  action readRole(i: int): bool = all {
    phase.get(i) == "reserved",
    phase' = phase.set(i, if (trust == "disabled") "denied" else "cleared"),
    required' = required,
    primary' = primary, marks' = marks, trust' = trust,
    history' = if (trust == "disabled") history
      else { ...history, cleared: cleared.union(Set(i)) },
  }

  action release(i: int): bool = all {
    phase.get(i) == "cleared",
    phase' = phase.set(i, "accepted"),
    required' = required,
    primary' = primary, marks' = marks, trust' = trust, history' = history,
  }

  action step = any {
    { nondet i = attempts.oneOf()
      any {
        prepare(i),
        { nondet reply = Set("ok", "unavailable", "lost").oneOf()
          insert(i, reply) },
        { nondet delivered = Bool.oneOf()
          waitReply(i, delivered) },
        readRole(i), release(i),
      }
    },
    { nondet n = replicas.oneOf()
      any { replicate(n), promote(n) }
    },
    expose,
    disable,
  }

  val confirmedBeforeReturn = accepted.subseteq(history.confirmed)
  val noOrphanWait = attempts.forall(i => phase.get(i) == "waiting" implies marks.get(primary) == i)
  val retainedMarks = history.confirmed.exclude(history.lost).forall(i => marks.get(primary) == i)
  val singleUseIfRetained = history.lost == Set() implies
    (history.confirmed.size() <= 1 and accepted.size() <= 1)
  val readBeforeReturn = accepted.subseteq(cleared) and cleared.subseteq(history.confirmed)
  val noClearAfterDisable = trust == "disabled" implies cleared == history.atDisable
  val noAckLossWithBothReplicas = required == 2 implies history.lost == Set()

  run setOnlyTest = start(0).then(prepare(1)).then(insert(1, "ok")).then(readRole(1)).then(release(1))
    .expect(accepted == Set(1) and marks.get(1) == 0 and marks.get(2) == 0)

  run bothCopiesTest = start(2).then(prepare(1)).then(insert(1, "ok"))
    .then(replicate(1)).then(replicate(2)).then(waitReply(1, true))
    .then(promote(2)).then(readRole(1)).then(release(1)).then(prepare(2)).then(insert(2, "ok"))
    .expect(accepted == Set(1) and marks.get(primary) == 1 and phase.get(2) == "duplicate")

  run reducedCapacityTest = start(2).then(promote(1)).then(prepare(1))
    .then(insert(1, "ok")).then(replicate(2)).then(waitReply(1, true))
    .expect(phase.get(1) == "short" and accepted == Set())

  run retainedPromotionTest = start(1).then(prepare(1)).then(prepare(2))
    .then(insert(1, "ok")).then(replicate(1)).then(waitReply(1, true))
    .then(readRole(1)).then(release(1)).then(promote(1)).then(insert(2, "ok"))
    .expect(accepted == Set(1) and phase.get(2) == "duplicate" and history.lost == Set())

  run staleTargetTest = start(1).then(prepare(1)).then(insert(1, "ok"))
    .then(replicate(1)).then(waitReply(1, true)).then(readRole(1)).then(release(1)).then(promote(2))
    .expect(history.lost == Set(1) and marks.get(primary) == 0)

  run shortWaitTest = start(1).then(prepare(1)).then(insert(1, "ok")).then(waitReply(1, true))
    .then(prepare(2)).then(insert(2, "ok"))
    .expect(phase.get(1) == "short" and phase.get(2) == "duplicate" and accepted == Set())

  run lostWaitTest = start(1).then(prepare(1)).then(insert(1, "ok"))
    .then(replicate(2)).then(waitReply(1, false)).then(promote(2))
    .then(prepare(2)).then(insert(2, "ok"))
    .expect(phase.get(1) == "disconnected" and phase.get(2) == "duplicate" and accepted == Set())

  run interruptedWaitTest = start(1).then(prepare(1)).then(insert(1, "ok")).then(promote(1))
    .expect(phase.get(1) == "disconnected" and history.confirmed == Set())
    .then(prepare(2)).then(insert(2, "ok")).then(replicate(2))
    .then(waitReply(2, true)).then(readRole(2)).then(release(2)).expect(accepted == Set(2))

  run unavailableTest = start(1).then(prepare(1)).then(insert(1, "unavailable"))
    .expect(marks.get(primary) == 0 and phase.get(1) == "unavailable")
    .then(prepare(2)).then(insert(2, "ok")).then(replicate(1))
    .then(waitReply(2, true)).then(readRole(2)).then(release(2)).expect(accepted == Set(2))

  run lostSetTest = start(1).then(prepare(1)).then(insert(1, "lost"))
    .then(prepare(2)).then(insert(2, "ok"))
    .expect(phase.get(1) == "disconnected" and phase.get(2) == "duplicate" and accepted == Set())

  run observedDisableTest = start(1).then(prepare(1)).then(insert(1, "ok"))
    .then(expose).then(disable).then(replicate(1)).then(waitReply(1, true)).then(readRole(1))
    .expect(history.confirmed == Set(1) and phase.get(1) == "denied" and accepted == Set())

  run unobservedExposureTest = start(1).then(prepare(1)).then(expose).then(insert(1, "ok"))
    .then(replicate(1)).then(waitReply(1, true)).then(readRole(1)).then(release(1)).expect(accepted == Set(1))

  run noticeAfterReadTest = start(1).then(prepare(1)).then(insert(1, "ok"))
    .then(replicate(1)).then(waitReply(1, true)).then(readRole(1))
    .then(disable).then(release(1))
    .expect(accepted == Set(1) and history.returnedAtDisable == Set() and history.atDisable == Set(1))
}
