// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

// SSOT §18.2. One published allocation, source 1, contending reconnects
// 2 and 3. The controller uses a durable, serializable inventory. A
// transition that declines a request leaves the allocation unchanged.
module KVHandoff {
  pure val original = 4
  pure val interval = 2
  pure val targets = Set(2, 3)
  // Earliest permit and destination decision expiry. Neither extends D.
  pure def cap(c: int): int = if (c == 3) 3 else 5
  pure def earlier(a: int, b: int): int = if (a < b) a else b

  // Class representatives for trusted equality comparisons. authority
  // includes principal, key, grant, scopes, delegation and policy revision.
  type Claim = { logical: int, source: int, generation: int, target: int,
                 nextGen: int, permit: int, tenant: int, authority: int,
                 task: int, backend: int, modelEpoch: int, prefix: int }
  pure def expected(c: int): Claim = {
    logical: 9, source: 1, generation: 1, target: c, nextGen: 2,
    permit: c, tenant: 1, authority: 1, task: 1, backend: 1, modelEpoch: 1, prefix: 1
  }
  pure def proposals(c: int): Set[Claim] = {
    val p = expected(c)
    Set(p, { ...p, logical: 8 }, { ...p, source: 3 }, { ...p, generation: 0 },
      { ...p, target: 5 - c }, { ...p, nextGen: 1 }, { ...p, permit: 0 },
      { ...p, tenant: 2 }, { ...p, authority: 2 }, { ...p, task: 2 },
      { ...p, backend: 2 }, { ...p, modelEpoch: 2 }, { ...p, prefix: 2 })
  }

  type Slot = { optIn: bool, phase: str, now: int, window: int, deadline: int,
                candidate: int, generation: int, owners: Set[int], worker: int,
                spent: Set[int], stop: str }
  var s: Slot
  // History never decides admission. Observe actual effects even when
  // the caller loses the response or a later invalidation suppresses output.
  var seen: { commits: Set[int], badMove: bool, badRead: bool, badOutput: bool,
              released: Set[int], purged: bool, lostAt: int, receipt: int }

  action start(opt: bool): bool = all {
    s' = { optIn: opt, phase: "source", now: 0, window: 0, deadline: original,
           candidate: 0, generation: 1, owners: Set(1), worker: 0, spent: Set(), stop: "" },
    seen' = { commits: Set(), badMove: false, badRead: false, badOutput: false,
              released: Set(), purged: false, lostAt: 0, receipt: 0 },
  }

  action init = { nondet opt = Bool.oneOf() start(opt) }
  val closed = s.phase == "pending" or s.phase == "destroyed"
  val waiting = s.phase == "hold" or s.phase == "prepared"

  // A hold is local, unreadable and finite. A duplicate loss notice
  // cannot restart the window. A successor loss always starts cleanup.
  pure def fence(x: Slot, reason: str): Slot =
    { ...x, owners: Set(), phase: "pending", stop: reason }

  action disconnect(c: int): bool = {
    val lost = (s.phase == "source" and c == 1) or
      ((s.phase == "prepared" or s.phase == "target") and c == s.candidate)
    val hold = lost and s.optIn and s.phase == "source"
    all {
      s' = if (hold)
        { ...s, owners: Set(), phase: "hold", window: earlier(original, s.now + interval) }
        else if (lost) fence(s, "loss") else s,
      seen' = if (lost and c == 1) { ...seen, lostAt: s.now } else seen,
    }
  }

  // Only the local controller selects the candidate and mints a permit.
  // Contenders may prepare while the old worker drains. A permit is
  // bound to one target and cannot be swapped by a second preparation.
  action prepare(c: int, authorized: bool): bool = all {
    s' = if (s.phase == "hold" and authorized and targets.contains(c) and s.now < cap(c))
      { ...s, phase: "prepared", candidate: c } else s,
    seen' = seen,
  }

  // fresh is a new Section 12 decision for this exact handoff, including
  // current channel and attestation checks and a confirmed reservation.
  action commit(p: Claim, fresh: bool): bool = {
    val c = s.candidate
    val ok = s.phase == "prepared" and s.worker == 0 and fresh
      and p == expected(c) and s.now < s.window and s.now < cap(c)
    all {
      s' = if (ok) { ...s, phase: "target", generation: p.nextGen,
        owners: Set(p.target), deadline: earlier(s.deadline, cap(c)) } else s,
      seen' = if (ok) { ...seen, commits: seen.commits.union(Set(p.target)),
        badMove: seen.badMove or not(s.optIn) or seen.commits != Set()
          or s.worker != 0 or s.owners != Set() or s.stop != "" or not(fresh)
          or p != expected(c) or s.now >= original or s.now >= seen.lostAt + interval or s.now >= cap(c) }
        else seen,
    }
  }

  // Each channel has one independent inference decision in this graph.
  // The handoff decision cannot stand in for the inference decision.
  def legitimate(c: int): bool = s.stop == "" and s.now < original and
    ((s.phase == "source" and c == 1 and s.generation == 1) or
     (s.phase == "target" and c == s.candidate and s.generation == 2 and s.now < cap(c)))

  action read(c: int, fresh: bool): bool = {
    val ok = s.owners.contains(c) and s.worker == 0 and fresh
      and not(s.spent.contains(c)) and s.now < s.deadline
    all {
      s' = if (ok) { ...s, worker: c, spent: s.spent.union(Set(c)) } else s,
      seen' = if (ok) { ...seen, badRead: seen.badRead or not(legitimate(c))
        or not(fresh) or s.spent.contains(c) } else seen,
    }
  }

  // A worker can finish after its own request or its channel expired.
  action finish(current: bool): bool = {
    val c = s.worker
    val publish = current and s.owners.contains(c) and s.now < s.deadline
    all {
      c != 0,
      s' = { ...s, worker: 0 },
      seen' = if (publish) { ...seen, released: seen.released.union(Set(c)),
        badOutput: seen.badOutput or not(current) or not(legitimate(c)) } else seen,
    }
  }

  action tick = {
    val t = s.now + 1
    val x = { ...s, now: t }
    val expired = t >= s.deadline or (waiting and t >= s.window)
      or (s.phase == "prepared" and t >= cap(s.candidate))
    all {
      not(closed),
      s' = if (expired) fence(x, "expired") else x,
      seen' = seen,
    }
  }

  // Close, observed revocation, incompatible policy/model change,
  // ownership uncertainty and restart all have the same local effect.
  action terminate(reason: str): bool = all {
    not(closed), s' = fence(s, reason), seen' = seen,
  }

  // 0 selects the logical session. Old aliases must still resolve
  // after commit. A prepared candidate is not yet a recorded owner.
  action purge(c: int, authorized: bool): bool = {
    val matched = c == 0 or c == 1 or (s.generation == 2 and c == s.candidate)
    all {
      s' = if (authorized and matched and not(closed)) fence(s, "purge") else s,
      seen' = if (authorized and (c == 0 or c == 1 or seen.commits.contains(c)))
        { ...seen, purged: true } else seen,
    }
  }

  // A matched receipt abstracts complete authenticated evidence for
  // this operation and all copies. A missing reply leaves cleanup pending.
  action confirm(g: int, matched: bool): bool = {
    val ok = s.phase == "pending" and s.worker == 0 and matched and g == s.generation
    all {
      s' = if (ok) { ...s, phase: "destroyed" } else s,
      seen' = if (ok and matched) { ...seen, receipt: g } else seen,
    }
  }

  action step = any {
    tick,
    { nondet c = Set(1, 2, 3).oneOf()
      disconnect(c) },
    { nondet c = Set(1, 2, 3).oneOf()
      nondet ok = Bool.oneOf()
      prepare(c, ok) },
    { nondet p = proposals(s.candidate).oneOf()
      nondet ok = Bool.oneOf()
      commit(p, ok) },
    { nondet c = Set(1, 2, 3).oneOf()
      nondet ok = Bool.oneOf()
      read(c, ok) },
    { nondet ok = Bool.oneOf()
      finish(ok) },
    { nondet reason = Set("end", "revoke", "restart").oneOf()
      terminate(reason) },
    { nondet c = Set(0, 1, 2, 3).oneOf()
      nondet ok = Bool.oneOf()
      purge(c, ok) },
    { nondet g = Set(1, 2).oneOf()
      nondet ok = Bool.oneOf()
      confirm(g, ok) },
  }

  val strictIsolation = s.optIn or (seen.commits == Set() and (s.phase == "source" or closed))
  val soleOwner = s.owners ==
    (if (s.phase == "source") Set(1) else if (s.phase == "target") Set(s.candidate) else Set())
  val oneMove = not(seen.badMove) and
    (if (s.generation == 1) seen.commits == Set()
     else s.generation == 2 and targets.contains(s.candidate) and seen.commits == Set(s.candidate))
  val validAccess = not(seen.badRead) and not(seen.badOutput)
    and seen.released.subseteq(s.spent) and s.spent.subseteq(seen.commits.union(Set(1)))
  val boundedRetention = s.deadline <= original and
    (s.generation == 2 implies s.deadline <= cap(s.candidate)) and
    (not(closed) implies s.now < s.deadline) and
    (waiting implies (s.now < s.window and s.window <= seen.lostAt + interval)) and
    (s.phase == "prepared" implies s.now < cap(s.candidate))
  val stopWins = (seen.purged or s.stop != "") implies (closed and s.owners == Set())
  val exactCleanup = s.phase == "destroyed" implies
    (s.worker == 0 and seen.receipt == s.generation and s.stop != "")

  action loss = disconnect(1)
  action offer = prepare(2, true)
  action move = commit(expected(2), true)
  run held = start(true).then(loss)
  run prepared = held.then(offer)
  run moved = prepared.then(move)

  run strictTest = start(false).then(loss).then(offer).then(move)
    .expect(s.phase == "pending" and seen.commits == Set() and strictIsolation)

  run drainTest = start(true).then(read(1, true)).then(loss).then(offer).then(move)
    .expect(s.phase == "prepared" and s.owners == Set())
    .then(finish(true)).then(move).then(read(2, true)).then(finish(true))
    .expect(s.generation == 2 and seen.released == Set(2) and oneMove)

  run authorizationTest = held.then(prepare(2, false)).then(prepare(1, true))
    .expect(s.phase == "hold").then(offer).then(commit(expected(2), false))
    .expect(s.phase == "prepared").then(move).then(read(2, false))
    .expect(s.phase == "target" and s.spent == Set())

  run scopeTest = prepared
    .then(commit({ ...expected(2), logical: 8 }, true))
    .then(commit({ ...expected(2), authority: 2 }, true))
    .then(commit({ ...expected(2), modelEpoch: 2 }, true))
    .then(commit({ ...expected(2), prefix: 2 }, true))
    .then(commit({ ...expected(2), generation: 0 }, true))
    .expect(s.owners == Set() and seen.commits == Set())

  run raceTest = prepared.then(prepare(3, true)).then(commit(expected(3), true))
    .expect(s.phase == "prepared" and s.candidate == 2)
    .then(move).then(move).then(commit(expected(3), true))
    .then(read(1, true)).then(read(3, true))
    .expect(oneMove and s.spent == Set() and s.owners == Set(2))

  run requestTest = moved.then(read(2, true)).then(finish(false)).then(read(2, true))
    .expect(s.worker == 0 and s.spent == Set(2) and seen.released == Set() and validAccess)

  run windowTest = held.then(tick).then(loss).then(offer).then(tick).then(move)
    .expect(s.now == 2 and s.stop == "expired" and s.generation == 1)

  run noRenewalTest = prepared.then(tick).then(move).then(tick).then(tick)
    .then(read(2, true)).then(tick).then(finish(true))
    .expect(s.spent == Set(2) and s.now == 4 and s.stop == "expired" and seen.released == Set())

  run afterWindowTest = moved.then(tick).then(tick).then(tick)
    .then(read(2, true)).then(finish(true))
    .expect(s.now > s.window and s.phase == "target" and seen.released == Set(2))

  run tighterTest = held.then(prepare(3, true)).then(commit(expected(3), true))
    .then(tick).then(tick).then(read(3, true)).then(tick).then(finish(true))
    .expect(s.now == 3 and s.stop == "expired" and s.spent == Set(3) and seen.released == Set())

  run targetLossTest = prepared.then(disconnect(2)).then(move)
    .expect(s.phase == "pending" and seen.commits == Set())

  run secondLossTest = moved.then(loss).expect(s.phase == "target")
    .then(disconnect(2)).then(prepare(3, true)).then(commit(expected(3), true))
    .expect(s.phase == "pending" and seen.commits == Set(2))

  run purgeFirstTest = prepared.then(purge(2, true)).then(purge(1, false))
    .expect(s.phase == "prepared").then(purge(0, true)).then(move)
    .expect(s.phase == "pending" and s.generation == 1 and seen.commits == Set())

  run purgeSourceTest = moved.then(read(2, true)).then(purge(1, true)).then(confirm(2, true))
    .expect(s.phase == "pending" and s.worker == 2).then(finish(true))
    .then(confirm(1, true)).then(confirm(2, false))
    .expect(s.phase == "pending" and seen.released == Set() and seen.receipt == 0)
    .then(confirm(2, true)).then(move).expect(s.phase == "destroyed" and exactCleanup)

  run purgeTargetTest = moved.then(purge(3, true)).expect(s.phase == "target")
    .then(purge(2, true)).expect(s.phase == "pending" and seen.purged)

  run revokedTest = prepared.then(terminate("revoke")).then(move).then(read(2, true))
    .expect(s.phase == "pending" and s.spent == Set() and seen.commits == Set())

  run logicalEndTest = held.then(terminate("end")).then(offer).then(move)
    .expect(s.phase == "pending" and s.owners == Set() and seen.commits == Set())

  run restartTest = moved.then(terminate("restart")).then(move).then(confirm(1, true))
    .expect(s.phase == "pending" and s.owners == Set() and oneMove)
}
