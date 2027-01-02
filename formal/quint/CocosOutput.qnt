// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0
module CocosOutput {
  // O09-R7, after namespace init is reaped. A hung-up anonymous pipe
  // contains a finite tail. Its writer may still be processing a chunk.
  // "eof" includes successful writes. "error" includes a short write.
  // The other kind of pipe may still have a producer, so bound its read.
  type S = { worker: str, out: str, diag: str, verdict: str }
  pure val pending = Set("finite","open")
  pure val streams = pending.union(Set("eof","error"))
  pure val labels = Set("outOK","outFail","diagOK","diagFail","deadline","join")
  pure def start(w: str, a: str, b: str): S =
    { worker: w, out: a, diag: b, verdict: "waiting" }
  pure def copy(x: str, a: str, ok: str, bad: str): str = {
    if (not(pending.contains(x))) x
    else if (a == ok) "eof"
    else if (a == bad or (x == "open" and a == "deadline")) "error"
    else x
  }
  pure def joined(s: S): bool = not(pending.contains(s.out) or pending.contains(s.diag))
  pure def decide(s: S): str = {
    if (s.worker == "nonzero") "workerError"
    else if (s.out == "error" or s.diag == "error") "copyError"
    else "success"
  }
  pure def move(s: S, a: str): S = {
    if (s.verdict != "waiting") s
    else if (a == "join" and joined(s)) { ...s, verdict: decide(s) }
    else { ...s, out: copy(s.out,a,"outOK","outFail"), diag: copy(s.diag,a,"diagOK","diagFail") }
  }
  pure def safe(s: S): bool = and {
    (s.verdict != "waiting") implies joined(s),
    (s.verdict == "success") implies (s.worker == "zero" and s.out == "eof" and s.diag == "eof"),
    (s.verdict == "workerError") implies s.worker == "nonzero",
    (s.verdict == "copyError") implies (s.worker == "zero" and
      (s.out == "error" or s.diag == "error"))
  }
  pure val inputs = Set("zero","nonzero").map(w =>
    streams.map(a => streams.map(b => start(w,a,b))).flatten()).flatten()
  pure val states = inputs.union(inputs.map(p => move(p,"join")))
  pure def play(w: str, xs: List[str]): S =
    xs.foldl(start(w,"finite","finite"), (p,a) => move(p,a))
  var s: S
  action init = s' = start("zero","finite","finite")
  run closureTest = init.expect(and {
    q::debug("output states", states.size()) == 40,
    q::debug("labelled edges incl stutter", states.size() * labels.size()) == 240,
    states.forall(p => safe(p) and labels.forall(a => {
      val t = move(p,a)
      and {
        states.contains(t),
        (p.verdict != "waiting") implies t == p,
        (a == "join" and joined(p)) implies t.verdict != "waiting",
        (p.out == "error") implies t.out == "error",
        (p.diag == "error") implies t.diag == "error",
        (a == "deadline") implies and {
          (p.out == "finite") implies t.out == "finite",
          (p.diag == "finite") implies t.diag == "finite",
          (p.out == "open") implies t.out == "error",
          (p.diag == "open") implies t.diag == "error"
        }
      }
    }))
  })
  run heldTest = init.expect(and {
    play("zero",["deadline","outOK","join"]).verdict == "waiting",
    play("zero",["deadline","outOK","diagOK","join"]).verdict == "success",
    play("zero",["deadline","outOK","diagFail","join"]).verdict == "copyError",
    play("nonzero",["diagFail","deadline","outOK","join"]).verdict == "workerError"
  })
  run controlsTest = init.expect(and {
    not(safe({ ...start("zero","eof","finite"), verdict: "success" })),
    not(safe({ ...start("zero","error","eof"), verdict: "success" }))
  })
}
