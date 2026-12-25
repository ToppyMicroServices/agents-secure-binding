// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

// SSOT 11.3. Two one-shot requests multiplexed on one live endpoint.
// Trusted local assignments, signed observations and the actual worker
// selected at each use are separate inputs. No NVIDIA or TLS API model.
module CompositeAttestation {
  type Request = { channel: int, task: int, nonce: int }
  type Target = { cpu: int, peer: int, link: int, context: int, model: int, epoch: int }
  type Reports = { supported: bool, accepted: bool, cpuOK: bool, gpuOK: bool,
                   cpuFor: Request, gpuFor: Request, device: int, secure: bool, path: Target }
  type Observation = { job: Request, actual: Target, secure: bool, recipient: Request }

  pure val ids = Set(1, 2)
  pure def request(i: int): Request = { channel: 1, task: i, nonce: i }
  pure def assigned(i: int): Target =
    { cpu: 1, peer: 1, link: 1, context: i, model: 1, epoch: 1 }
  pure def valid(i: int): Reports =
    { supported: true, accepted: true, cpuOK: true, gpuOK: true,
      cpuFor: request(i), gpuFor: request(i), device: 1, secure: true, path: assigned(i) }

  // Each report can be authentic yet refer to a different request or
  // device. Include a matched pair on a different GPU outside policy.
  pure def reports(i: int): Set[Reports] = {
    val r = valid(i)
    val q = request(i)
    val t = assigned(i)
    Set(r, { ...r, supported: false }, { ...r, accepted: false },
      { ...r, cpuOK: false }, { ...r, gpuOK: false }, { ...r, secure: false },
      { ...r, cpuFor: { ...q, channel: 2 } }, { ...r, gpuFor: { ...q, channel: 2 } },
      { ...r, cpuFor: { ...q, task: 3 - i } }, { ...r, gpuFor: { ...q, nonce: 3 - i } },
      { ...r, device: 2 }, { ...r, path: { ...t, peer: 2 } },
      { ...r, device: 2, path: { ...t, peer: 2 } },
      { ...r, path: { ...t, link: 2 } }, { ...r, path: { ...t, epoch: 2 } },
      { ...r, path: { ...t, context: 3 - i } },
      { ...r, path: { ...t, model: 2 } }, { ...r, path: { ...t, cpu: 2 } })
  }

  pure def expected(i: int): Observation =
    { job: request(i), actual: assigned(i), secure: true, recipient: request(i) }
  pure def observations(i: int): Set[Observation] = {
    val o = expected(i)
    val t = assigned(i)
    val q = request(i)
    Set(o, { ...o, job: request(3 - i) }, { ...o, job: { ...q, channel: 2 } },
      { ...o, job: { ...q, nonce: 3 - i } }, { ...o, job: { ...q, task: 3 - i } },
      { ...o, recipient: request(3 - i) }, { ...o, recipient: { ...q, channel: 2 } },
      { ...o, secure: false }, { ...o, actual: { ...t, cpu: 2 } },
      { ...o, actual: { ...t, peer: 2 } }, { ...o, actual: { ...t, link: 2 } },
      { ...o, actual: { ...t, context: 3 - i } }, { ...o, actual: { ...t, model: 2 } },
      { ...o, actual: { ...t, epoch: 2 } })
  }

  var phase: int -> str
  var now: int
  var stopped: bool
  // Observations never drive the gate. Include effects already performed
  // even if cancellation later discards the output.
  var seen: { allowed: Set[int], fed: Set[int], submitted: Set[int], released: Set[int],
              badEvidence: bool, diverted: bool, late: bool, duplicate: bool }

  action init = all {
    phase' = ids.mapBy(_ => "new"), now' = 0, stopped' = false,
    seen' = { allowed: Set(), fed: Set(), submitted: Set(), released: Set(),
      badEvidence: false, diverted: false, late: false, duplicate: false },
  }

  // i also names the earliest deadline for request i. accepted abstracts
  // the independent Section 12 decision with confirmation and refresh.
  def live(i: int): bool = not(stopped) and now < i

  action authorize(i: int, r: Reports): bool = {
    val fresh = phase.get(i) == "new"
    val issue = fresh and live(i) and r.supported and r.accepted and r.cpuOK and r.gpuOK
      and r.cpuFor == request(i) and r.gpuFor == request(i)
      and r.secure and r.device == r.path.peer and r.path == assigned(i)
    all {
      phase' = if (issue) phase.set(i, "armed") else if (fresh) phase.set(i, "denied") else phase,
      seen' = if (issue) { ...seen, allowed: seen.allowed.union(Set(i)),
        badEvidence: seen.badEvidence or r != valid(i),
        late: seen.late or stopped or now >= i,
        duplicate: seen.duplicate or seen.allowed.contains(i) } else seen,
      now' = now, stopped' = stopped,
    }
  }

  // A duplicate or out-of-order delivery has no authority. At the
  // indicated stage, check and use are atomic with respect to fencing.
  action use(i: int, op: str, o: Observation): bool = {
    val feed = op == "feed"
    val submit = op == "submit"
    val release = op == "release"
    val before = if (feed) "armed" else if (submit) "loaded" else "running"
    val after = if (feed) "loaded" else if (submit) "running" else "done"
    val ready = phase.get(i) == before
    val allow = ready and live(i) and o.secure and o.job == request(i)
      and o.actual == assigned(i) and o.recipient == request(i)
    all {
      phase' = if (allow) phase.set(i, after) else if (ready) phase.set(i, "denied") else phase,
      seen' = if (allow) { ...seen,
        fed: if (feed) seen.fed.union(Set(i)) else seen.fed,
        submitted: if (submit) seen.submitted.union(Set(i)) else seen.submitted,
        released: if (release) seen.released.union(Set(i)) else seen.released,
        diverted: seen.diverted or o != expected(i),
        late: seen.late or stopped or now >= i,
        duplicate: seen.duplicate or (feed and seen.fed.contains(i))
          or (submit and seen.submitted.contains(i)) or (release and seen.released.contains(i)) }
        else seen,
      now' = now, stopped' = stopped,
    }
  }

  action tick = all {
    now < 2, now' = now + 1, stopped' = stopped, phase' = phase, seen' = seen,
  }

  // Loss of trusted state, restart, close, revocation or reset of this
  // shared path retires both permissions. Old observations can still arrive.
  action fence = all {
    stopped' = true, now' = now, phase' = phase, seen' = seen,
  }

  action step = any {
    { nondet i = ids.oneOf()
      nondet r = reports(i).oneOf()
      authorize(i, r) },
    { nondet i = ids.oneOf()
      nondet op = Set("feed", "submit", "release").oneOf()
      nondet o = observations(i).oneOf()
      use(i, op, o) },
    tick, fence,
  }

  val bothAppraised = not(seen.badEvidence)
  val exactTarget = not(seen.diverted)
  val noLateUse = not(seen.late)
  val oneShot = not(seen.duplicate)
  val ordered = seen.released.subseteq(seen.submitted)
    and seen.submitted.subseteq(seen.fed) and seen.fed.subseteq(seen.allowed)

  run concurrentTest = init.then(authorize(1, valid(1))).then(authorize(2, valid(2)))
    .then(use(1, "feed", expected(1))).then(use(2, "feed", expected(2)))
    .then(use(2, "submit", expected(2))).then(use(1, "submit", expected(1)))
    .then(use(1, "release", expected(1))).then(use(2, "release", expected(2)))
    .expect(seen.released == ids and oneShot and ordered)

  run sameChallengeTest = init.then(authorize(1, { ...valid(1), device: 2 }))
    .then(use(1, "feed", expected(1))).expect(seen.allowed == Set() and seen.fed == Set())

  run unapprovedPairTest = init
    .then(authorize(1, { ...valid(1), device: 2, path: { ...assigned(1), peer: 2 } }))
    .expect(seen.allowed == Set())

  run mixedSessionTest = init
    .then(authorize(1, { ...valid(1), cpuFor: { ...request(1), channel: 2 } }))
    .then(authorize(2, { ...valid(2), gpuFor: { ...request(2), channel: 2 } }))
    .expect(seen.allowed == Set())

  run noFallbackTest = init.then(authorize(1, { ...valid(1), supported: false }))
    .then(authorize(2, { ...valid(2), accepted: false })).expect(seen.allowed == Set())

  run changedLinkTest = init.then(authorize(1, valid(1)))
    .then(use(1, "feed", { ...expected(1), actual: { ...assigned(1), link: 2 } }))
    .expect(seen.fed == Set() and phase.get(1) == "denied")

  run queuedDiversionTest = init.then(authorize(1, valid(1))).then(use(1, "feed", expected(1)))
    .then(use(1, "submit", { ...expected(1), actual: { ...assigned(1), peer: 2 } }))
    .then(use(1, "submit", expected(1))).expect(seen.submitted == Set())

  run newGenerationTest = init.then(authorize(1, valid(1))).then(use(1, "feed", expected(1)))
    .then(use(1, "submit", { ...expected(1), actual: { ...assigned(1), epoch: 2 } }))
    .expect(seen.submitted == Set())

  run changedModelTest = init.then(authorize(1, valid(1))).then(use(1, "feed", expected(1)))
    .then(use(1, "submit", { ...expected(1), actual: { ...assigned(1), model: 2 } }))
    .expect(seen.submitted == Set())

  run wrongRecipientTest = init.then(authorize(1, valid(1))).then(use(1, "feed", expected(1)))
    .then(use(1, "submit", expected(1)))
    .then(use(1, "release", { ...expected(1), recipient: request(2) }))
    .expect(seen.released == Set())

  run cutoffTest = init.then(authorize(1, valid(1))).then(use(1, "feed", expected(1)))
    .then(use(1, "submit", expected(1))).then(tick).then(use(1, "release", expected(1)))
    .then(authorize(2, valid(2))).then(use(2, "feed", expected(2)))
    .expect(seen.released == Set() and seen.fed == ids and noLateUse)

  run resetTest = init.then(authorize(1, valid(1))).then(use(1, "feed", expected(1)))
    .then(fence).then(use(1, "submit", expected(1))).then(authorize(2, valid(2)))
    .expect(seen.allowed == Set(1) and seen.submitted == Set())

  run duplicateTest = init.then(authorize(1, valid(1))).then(use(1, "feed", expected(1)))
    .then(use(1, "submit", expected(1))).then(authorize(1, valid(1)))
    .then(use(1, "submit", expected(1))).then(use(1, "release", expected(1)))
    .expect(oneShot and seen.released == Set(1))
}
