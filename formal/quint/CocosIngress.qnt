// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

// Local lifecycle only. See docs/o09-cocos-next-ingress.md for assumptions.
module CocosIngress {
  // issued is the upstream durable reservation (assumed). calls records
  // attempted proxy starts. gen names distinct objects, not computation IDs.
  type State = { gate: str, issued: Set[int], pending: Set[int], calls: List[int],
    gen: int, cfg: str, live: Set[int] }
  pure val empty: State = { gate: "idle", issued: Set(), pending: Set(), calls: [],
    gen: 0, cfg: "", live: Set() }
  pure val labels = Set("askA", "askB", "startA", "startB", "bind", "bindErr",
    "stop", "closed", "errLive", "errGone", "oldNil")
  pure def profile(i: int): str = if (i == 1) "A" else "B"
  pure def move(s: State, a: str): State = {
    val i = if (a == "askA" or a == "startA") 1 else 2
    if (a == "askA" or a == "askB") {
      if (s.issued.contains(i)) s else
        { ...s, issued: s.issued.union(Set(i)), pending: s.pending.union(Set(i)) }
    } else if (s.gate == "binding") {
      if (a == "bind") { ...s, gate: "active", live: s.live.union(Set(s.gen)) }
      // Failed bind left no listener, other cleanup succeeded. Discard object.
      else if (a == "bindErr") { ...s, gate: "idle", cfg: "" }
      else s
    } else if (s.gate == "closing") {
      if (a == "closed") { ...s, gate: "idle", live: Set(), cfg: "" }
      else if (a == "errLive") { ...s, gate: "blocked" }
      else if (a == "errGone") { ...s, gate: "blocked", live: Set() }
      else s
    } else if ((a == "startA" or a == "startB") and s.pending.contains(i)) {
      val t = { ...s, pending: s.pending.exclude(Set(i)) }
      if (s.gate == "idle")
        { ...t, gate: "binding", calls: s.calls.append(i), gen: s.gen + 1, cfg: profile(i) }
      else t
    } else if (a == "stop" and s.gate == "active") { ...s, gate: "closing" }
    // A hypothetical later nil from an old object cannot clear the guard.
    else if (a == "oldNil" and s.gate == "blocked") s
    else s
  }

  pure def safe(s: State): bool = {
    val attempted = s.calls.indices().map(i => s.calls[i])
    and {
      attempted.size() == s.calls.length(), attempted.subseteq(s.issued),
      s.pending.subseteq(s.issued), s.pending.intersect(attempted) == Set(),
      s.gen == s.calls.length(),
      if (s.gate == "idle") s.cfg == ""
        else s.gen > 0 and s.cfg == profile(s.calls[s.gen - 1]),
      s.live.subseteq(Set(s.gen)),
      (s.gate == "idle" or s.gate == "binding") implies s.live == Set(),
      (s.gate == "active" or s.gate == "closing") implies s.live == Set(s.gen),
    }
  }
  pure def edge(s: State, a: str, t: State): bool = and {
    s.issued.subseteq(t.issued),
    (a == "askA" and s.issued.contains(1) or a == "askB" and s.issued.contains(2)) implies t == s,
    (s.gate != "idle") implies (s.calls == t.calls and s.gen == t.gen),
    ((s.gate == "binding" or s.gate == "closing") and
      Set("startA", "startB", "stop").contains(a)) implies t == s,
    (s.gate == "active" and a != "stop") implies
      (t.gate == "active" and t.cfg == s.cfg and t.live == s.live),
    (s.gate == "blocked" or (s.gate == "closing" and Set("errLive", "errGone").contains(a)))
      implies t.gate == "blocked",
  }

  // At most 2 * (ask, start, bind, stop, close). Check closure explicitly.
  pure val reached = 1.to(10).fold({ seen: Set(empty), todo: Set(empty) }, (b, _) => {
    val frontier = b.todo.map(s => labels.map(a => move(s, a))).flatten().exclude(b.seen)
    { seen: b.seen.union(frontier), todo: frontier }
  }).seen
  var job: State
  action init = job' = empty
  action take(a: str): bool = job' = move(job, a)
  run closureTest = init.expect({
    val states = reached
    and {
      q::debug("states", states.size()) == 50,
      q::debug("labelled transitions incl stutter", states.size() * labels.size()) == 550,
      states.forall(s => safe(s) and labels.forall(a => {
        val t = move(s, a)
        states.contains(t) and edge(s, a, t)
      })),
    }
  })
  run first = init.then(take("askA")).then(take("startA")).then(take("bind"))
    .expect(job.live == Set(1) and job.cfg == "A")
  run second = take("startB").then(take("bind")).expect(job.calls == [1,2]
    and job.gen == 2 and job.live == Set(2) and job.cfg == "B")
  run twoJobsTest = first.then(take("stop")).then(take("askB")).then(take("startB"))
    .expect(job.gate == "closing" and job.pending == Set(2)).then(take("closed"))
    .then(second).then(take("stop")).then(take("closed")).expect(job.live == Set())
  run overlapTest = init.then(take("askA")).then(take("startA")).then(take("stop"))
    .then(take("askB")).then(take("startB")).then(take("bind"))
    .then(take("askA")).then(take("startB"))
    .expect(job.pending == Set() and job.calls == [1] and job.cfg == "A" and job.live == Set(1))
  run recoverTest = init.then(take("askA")).then(take("startA")).then(take("bindErr"))
    .then(take("askA")).expect(job.pending == Set() and job.gate == "idle" and job.live == Set())
    .then(take("askB")).then(second)
  run blockedTest = first.then(take("stop")).then(take("errGone")).then(take("oldNil"))
    .then(take("askB")).then(take("startB"))
    .expect(job.gate == "blocked" and job.pending == Set() and job.calls == [1] and job.live == Set())
  run stillLiveTest = first.then(take("stop")).then(take("errLive")).then(take("oldNil"))
    .then(take("askB")).then(take("startB"))
    .expect(job.gate == "blocked" and job.pending == Set() and job.calls == [1] and job.live == Set(1))
}
