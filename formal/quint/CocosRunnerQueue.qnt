// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0
module CocosRunnerQueue {
  // One normally exiting worker, one stderr write. Old copy awaits a direct
  // warning RPC. Expiry closes pipes but still awaits the blocked writer.
  pure def direct(labels: List[str]): str = labels.foldl("copying", (w, a) =>
    if (w == "copying" and a == "expire") "expired"
    else if (a == "ack" and w == "expired") "waitError"
    else if (a == "ack" and w == "copying") "ok" else w)

  // One sender. Admission of the warning finishes copying if space is free.
  // Full queues can still block. RPC outcomes abstract retries. Local ACKs only.
  pure val records = ["notice", "warning", "shutdown"]
  type State = { cap: int, n: int, q: List[str], tx: str, sent: List[str],
    acks: int, failed: bool, stage: str }
  pure def start(k: int): State = { cap: k, n: 0, q: [], tx: "", sent: [],
    acks: 0, failed: false, stage: "open" }
  pure val labels = Set("put", "send", "ack", "fail", "cancel", "stop", "join",
    "close", "finish", "timeout")
  pure def terminal(s: State): bool = Set("ok", "error", "timeout").contains(s.stage)
  pure def idle(s: State): bool = s.tx == "" and s.q == []
  pure def move(s: State, a: str): State = {
    if (terminal(s)) s
    else if (a == "stop" and s.stage == "open") { ...s, stage: "stopping" }
    else if (a == "timeout" and s.stage != "open") { ...s, stage: "timeout" }
    else if (a == "join" and s.stage == "stopping" and s.n == 2) { ...s, stage: "joined" }
    else if (a == "put" and s.q.length() < s.cap and
        (s.n < 2 or (s.stage == "joined" and s.n == 2)))
      { ...s, q: s.q.append(records[s.n]), n: s.n + 1 }
    else if (a == "send" and s.tx == "" and s.q != [])
      { ...s, tx: s.q.head(), q: s.q.tail() }
    else if (Set("ack", "fail", "cancel").contains(a) and s.tx != "")
      { ...s, tx: "", sent: s.sent.append(s.tx), acks: s.acks + (if (a == "ack") 1 else 0),
        failed: s.failed or a != "ack" }
    else if (a == "close" and s.stage == "joined" and s.n == 3) { ...s, stage: "closed" }
    else if (a == "finish" and s.stage == "closed" and idle(s))
      { ...s, stage: if (s.failed) "error" else "ok" }
    else s
  }
  pure def safe(s: State): bool = {
    val order = (if (s.tx == "") s.sent else s.sent.append(s.tx)).concat(s.q)
    and {
      s.n <= 3, s.q.length() <= s.cap, order == records.slice(0, s.n),
      s.acks <= s.sent.length(), s.failed == (s.acks != s.sent.length()),
      (s.stage == "joined") implies s.n >= 2,
      (s.stage == "closed") implies s.n == 3,
      (s.stage == "ok") implies (idle(s) and s.sent == records and s.acks == 3),
      (s.stage == "error") implies (idle(s) and s.sent == records and s.failed),
    }
  }
  pure def edge(s: State, a: str, t: State): bool = and {
    terminal(s) implies t == s, s.failed implies t.failed,
    (s.stage != "joined" and t.stage == "joined") implies (s.stage == "stopping" and s.n == 2),
    (s.stage != "closed" and t.stage == "closed") implies s.stage == "joined",
    (s.stage != "ok" and t.stage == "ok") implies s.stage == "closed",
    (a == "timeout" and s.stage != "open" and not(terminal(s))) implies t.stage == "timeout",
    (a == "put" and s.n < 2 and s.q.length() < s.cap and not(terminal(s))) implies t.n == s.n + 1,
  }

  // Three admissions, sends and replies plus stop, join, close, finish.
  pure val roots = Set(start(1), start(2))
  pure val reached = 1.to(13).fold({ seen: roots, todo: roots }, (b, _) => {
    val frontier = b.todo.map(s => labels.map(a => move(s, a))).flatten().exclude(b.seen)
    { seen: b.seen.union(frontier), todo: frontier }
  }).seen
  var s: State
  action init = s' = start(2)
  run closureTest = init.expect({
    val states = reached
    and {
      q::debug("states", states.size()) == 187,
      q::debug("labelled edges incl stutter", states.size() * labels.size()) == 1870,
      states.forall(p => safe(p) and labels.forall(a => {
        val t = move(p, a)
        states.contains(t) and edge(p, a, t)
      })),
    }
  })
  pure def play(p: State, xs: List[str]): State = xs.foldl(p, (t, a) => move(t, a))
  pure val joined = play(start(2), ["put","stop","put","join"])
  pure def drain(reply: str): State = play(joined, ["send",reply,"put","close",
    "send","ack","send","ack","finish"])
  run directTest = init.expect(direct(["ack","expire"]) == "ok"
    and direct(["expire","ack"]) == "waitError")
  run queuedTest = init.expect(joined.stage == "joined" and joined.acks == 0
    and joined.q == ["notice","warning"] and drain("ack").stage == "ok")
  run inFlightTest = init.expect({
    val w = play(joined, ["send","ack","put","close","send","finish"])
    w.tx == "warning" and w.stage == "closed" and move(w,"timeout").stage == "timeout"
  })
  run stickyTest = init.expect(Set("fail","cancel").forall(a =>
    drain(a).stage == "error" and drain(a).acks == 2))
  run pressureTest = init.expect({
    val blocked = play(start(1), ["put","stop","put","join","close"])
    blocked.n == 1 and blocked.stage == "stopping" and move(blocked,"timeout").stage == "timeout"
  })
  run controlsTest = init.expect(not(safe({ ...joined, q: ["warning","notice"] }))
    and not(safe({ ...drain("fail"), failed: false, stage: "ok" })))
}
