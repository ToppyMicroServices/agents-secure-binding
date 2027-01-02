// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

// SSOT 11.3.1. One public preload, one authorized attempt, one private
// slot. Target 1 is the granted allocation. 2 changes the job, child,
// peer, context or allocation generation. Validity includes device fencing.
module LlamaCleanup {
  type Observation = { op: str, target: int, valid: bool }
  type History = { sends: int, upload: bool, compute: bool, download: bool,
    native: bool, receipt: bool, zero: bool, releases: int, wrong: bool }
  var stage: str
  var fenced: bool
  var seen: History

  pure def ok(op: str): Observation = { op: op, target: 1, valid: true }
  pure val path = Map("fresh" -> "send", "send" -> "upload", "upload" -> "compute",
    "compute" -> "download", "download" -> "native", "native" -> "receipt",
    "receipt" -> "zero", "zero" -> "release")
  pure val terminal = Set("release", "retired")

  action init = all {
    stage' = "fresh", fenced' = false,
    seen' = {sends: 0, upload: false, compute: false, download: false,
      native: false, receipt: false, zero: false, releases: 0, wrong: false},
  }

  // send includes v1, replay and the two appraisals. Native confirmation
  // and a valid HTTP result are both required. Receipt stands for a
  // positive old count and exact matching slot and count. Zero is a fresh
  // idle readback. Arrival order between transports is abstracted.
  action observe(o: Observation): bool = {
    val op = o.op
    val active = not(terminal.contains(stage))
    val expected = if (active) path.get(stage) else "none"
    val clear = Set("native", "receipt", "zero").contains(op)
    val allowed = active and op == expected and (clear or not(fenced))
      and o.valid and o.target == 1
    all {
      stage' = if (allowed) op else if (active) "retired" else stage,
      fenced' = fenced,
      seen' = if (allowed) {
        sends: seen.sends + (if (op == "send") 1 else 0),
        upload: seen.upload or op == "upload",
        compute: seen.compute or op == "compute",
        download: seen.download or op == "download",
        native: seen.native or op == "native",
        receipt: seen.receipt or op == "receipt",
        zero: seen.zero or op == "zero",
        releases: seen.releases + (if (op == "release") 1 else 0),
        wrong: seen.wrong or o != ok(expected) or (not(clear) and fenced),
      } else seen,
    }
  }

  // Cancellation, reset, expiry and trust loss block release even if
  // independent cleanup of this allocation completes successfully.
  action fence = all { stage' = stage, seen' = seen, fenced' = true }
  action step = {
    nondet op = path.keys().exclude(Set("fresh")).union(Set("release")).oneOf()
    nondet target = Set(1, 2).oneOf()
    nondet valid = Set(true, false).oneOf()
    any { observe({ op: op, target: target, valid: valid }), fence }
  }

  val oneAttempt = seen.sends <= 1 and seen.releases <= 1 and not(seen.wrong)
  val executed = (seen.upload implies seen.sends == 1)
    and (seen.compute implies seen.upload) and (seen.download implies seen.compute)
  val verifiedRelease = seen.releases == 0 or
    (seen.download and seen.native and seen.receipt and seen.zero)

  action job = observe(ok("send")).then(observe(ok("upload")))
    .then(observe(ok("compute"))).then(observe(ok("download")))
  action clearSlot = observe(ok("native")).then(observe(ok("receipt"))).then(observe(ok("zero")))

  run successTest = init.then(job).then(clearSlot).then(observe(ok("release")))
    .then(observe(ok("send"))).then(observe(ok("release")))
    .expect(seen.sends == 1 and seen.releases == 1)
  run staleClearTest = init.then(job).then(observe({ ...ok("native"), target: 2 }))
    .then(clearSlot).then(observe(ok("release"))).expect(seen.releases == 0)
  run changedPeerTest = init.then(observe(ok("send")))
    .then(observe({ ...ok("upload"), target: 2 })).expect(not(seen.upload))
  run residualTest = init.then(job).then(observe(ok("native"))).then(observe(ok("receipt")))
    .then(observe({ ...ok("zero"), valid: false })).then(observe(ok("release")))
    .expect(seen.releases == 0 and not(seen.zero))
  run lostAckTest = init.then(job).then(observe(ok("native"))).then(observe(ok("zero")))
    .then(observe(ok("send"))).expect(stage == "retired" and seen.sends == 1)
  run cancellationTest = init.then(job).then(fence).then(clearSlot).then(observe(ok("release")))
    .expect(seen.zero and seen.releases == 0)
}
