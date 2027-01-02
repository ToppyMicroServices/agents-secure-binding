// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0
module CocosLifecycle {
  // One stop and the first requests on the next lifetime. Model only the
  // successful worker boundary. An action queued for the old lifetime can
  // still be scheduled. No assumption that a waiter runs before a sender.
  type S = { phase: str, oldLogged: int, parent: bool, waiter: bool,
    accepted: int, state: str }
  pure val initial = { phase: "old", oldLogged: 0, parent: true, waiter: false,
    accepted: 0, state: "complete" }
  pure val labels = Set("stop","runner","log","timeout","reset","waiter",
    "oldAction","manifest","algorithm","finish","parentEnd")
  pure def move(s: S, a: str, legacy: bool): S = {
    if (a == "parentEnd") { ...s, parent: false }
    else if (a == "stop" and Set("old","retry").contains(s.phase))
      { ...s, phase: "stopping" }
    else if (a == "runner" and s.phase == "stopping") { ...s, phase: "joinedRunner" }
    else if (a == "log" and Set("stopping","retry","joinedRunner").contains(s.phase)
        and s.oldLogged == 0) { ...s, oldLogged: 1 }
    else if (a == "timeout" and Set("stopping","joinedRunner").contains(s.phase))
      { ...s, phase: "retry" }
    else if (a == "reset" and s.phase == "joinedRunner" and s.parent
        and (s.oldLogged == 1 or legacy))
      { ...s, phase: "next", state: if (legacy and not(s.waiter)) "idle" else "manifest" }
    else if (a == "waiter") { ...s, waiter: true }
    else if (s.phase != "next" or not(s.parent)) s
    else if (a == "manifest" and s.state == "manifest")
      { ...s, accepted: s.accepted + 1, state: "algorithm" }
    else if (a == "algorithm" and s.state == "algorithm") { ...s, state: "running" }
    else if (a == "finish" and s.state == "running") { ...s, state: "readable" }
    else s
  }
  pure def safe(s: S): bool = and {
    s.accepted <= 1, s.oldLogged <= 1,
    (s.phase != "next") implies (s.accepted == 0 and s.state == "complete"),
    (s.phase == "next") implies (s.oldLogged == 1 and s.state != "idle"),
    (s.phase == "next" and s.accepted == 0) implies s.state == "manifest",
    (s.accepted == 1) implies Set("algorithm","running","readable").contains(s.state)
  }
  pure def edge(s: S, a: str, t: S): bool = and {
    (s.phase != "next" and t.phase == "next") implies
      (s.phase == "joinedRunner" and s.oldLogged == 1 and s.parent and t.state == "manifest"),
    (a == "oldAction") implies t == s,
    (s.phase == "next" and s.parent and s.accepted == 0 and a == "manifest") implies
      (t.accepted == 1 and t.state == "algorithm"),
    (a == "timeout" and s.phase == "joinedRunner") implies t.phase == "retry"
  }
  pure def play(xs: List[str], old: bool): S = xs.foldl(initial, (s, a) => move(s,a,old))
  pure val roots = Set(initial)
  pure val reached = 1.to(12).fold({ seen: roots, todo: roots }, (b, _) => {
    val frontier = b.todo.map(s => labels.map(a => move(s,a,false))).flatten().exclude(b.seen)
    { seen: b.seen.union(frontier), todo: frontier }
  }).seen
  var s: S
  action init = s' = initial
  run legacyTest = init.expect(and {
    not(safe(play(["stop","runner","log","reset"],true))),
    not(safe(play(["stop","runner","waiter","reset"],true)))
  })
  run closureTest = init.expect({
    val states = reached
    and {
      q::debug("states", states.size()) == 44,
      q::debug("labelled edges incl stutter", states.size() * labels.size()) == 484,
      states.forall(p => safe(p) and labels.forall(a => {
        val t = move(p,a,false)
        states.contains(t) and edge(p,a,t)
      }))
    }
  })
  run immediateTest = init.expect({
    val n = play(["stop","runner","log","reset","manifest","oldAction",
      "manifest","algorithm","finish"],false)
    not(n.waiter) and n.accepted == 1 and n.state == "readable"
  })
  run retryTest = init.expect({
    val n = play(["stop","runner","timeout","log","stop","runner","reset"],false)
    n.oldLogged == 1 and n.state == "manifest"
  })
  run canceledTest = init.expect(play(["stop","parentEnd","runner","log","reset",
    "manifest"],false).state == "complete")
}
