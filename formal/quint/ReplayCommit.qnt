// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

// SSOT §§12, 17, 22. Two attempts on one (audience, verifier_nonce)
// during retention. The second can race the first or retry after it.
// Signature, channel, freshness and policy checks are abstract inputs.
module ReplayCommit {
  pure val attempts = Set(1, 2)
  var phase: int -> str
  var expired: bool

  // Record the identities of writers, even if the reply is lost.
  // An empty set means that the shared atomic store has no mark.
  var writers: Set[int]

  // Observation history, never used to enable a transition.
  var validated: Set[int]
  var acknowledged: Set[int]
  var atExpiry: { writers: Set[int], accepted: Set[int] }

  val accepted = attempts.filter(i => phase.get(i) == "accepted")

  action init = all {
    phase' = attempts.mapBy(_ => "new"),
    expired' = false,
    writers' = Set(),
    validated' = Set(),
    acknowledged' = Set(),
    atExpiry' = { writers: Set(), accepted: Set() },
  }

  action prepare(i: int, valid: bool): bool = all {
    phase.get(i) == "new",
    phase' = phase.set(i, if (valid and not(expired)) "ready" else "rejected"),
    validated' = if (valid and not(expired)) validated.union(Set(i)) else validated,
    writers' = writers,
    acknowledged' = acknowledged,
    expired' = expired,
    atExpiry' = atExpiry,
  }

  // Failure before a write and loss of a successful write's acknowledgement
  // both fail closed, but they have different consequences for a retry.
  action commit(i: int, reply: str): bool = {
    val insert = not(expired) and reply != "unavailable" and writers == Set()
    all {
      phase.get(i) == "ready",
      writers' = if (insert) writers.union(Set(i)) else writers,
      acknowledged' = if (insert and reply == "ok") acknowledged.union(Set(i)) else acknowledged,
      phase' = phase.set(i,
        if (expired) "expired"
        else if (reply == "unavailable") "unavailable"
        else if (not(insert)) "duplicate"
        else if (reply == "lost") "lost"
        else "reserved"),
      validated' = validated,
      expired' = expired,
      atExpiry' = atExpiry,
    }
  }

  // The assertion may expire while the store call is in progress.
  action finish(i: int): bool = all {
    phase.get(i) == "reserved",
    phase' = phase.set(i, if (expired) "expired" else "accepted"),
    writers' = writers,
    validated' = validated,
    acknowledged' = acknowledged,
    expired' = expired,
    atExpiry' = atExpiry,
  }

  action expire = all {
    not(expired),
    expired' = true,
    atExpiry' = { writers: writers, accepted: accepted },
    phase' = phase,
    writers' = writers,
    validated' = validated,
    acknowledged' = acknowledged,
  }

  action step = {
    nondet i = attempts.oneOf()
    nondet valid = Bool.oneOf()
    nondet reply = Set("ok", "unavailable", "lost").oneOf()
    any { prepare(i, valid), commit(i, reply), finish(i), expire }
  }

  val checkedBeforeWrite = writers.subseteq(validated)
  val singleUse = writers.size() <= 1 and accepted.size() <= 1
  val committedBeforeReturn = accepted.subseteq(acknowledged) and acknowledged.subseteq(writers)
  val noLateReturn = expired implies accepted == atExpiry.accepted
  val noLateReservation = expired implies writers == atExpiry.writers

  run contentionTest = init.then(prepare(1, true)).then(prepare(2, true))
    .then(commit(2, "ok")).then(commit(1, "ok")).then(finish(2))
    .expect(accepted == Set(2) and phase.get(1) == "duplicate")

  run policyRetryTest = init.then(prepare(1, false))
    .expect(phase.get(1) == "rejected" and writers == Set())
    .then(prepare(2, true)).then(commit(2, "ok")).then(finish(2))
    .expect(accepted == Set(2))

  run unavailableRetryTest = init.then(prepare(1, true)).then(commit(1, "unavailable"))
    .expect(phase.get(1) == "unavailable" and writers == Set())
    .then(prepare(2, true)).then(commit(2, "ok")).then(finish(2))
    .expect(accepted == Set(2))

  run lostReplyTest = init.then(prepare(1, true)).then(commit(1, "lost"))
    .then(prepare(2, true)).then(commit(2, "ok"))
    .expect(phase.get(1) == "lost" and phase.get(2) == "duplicate" and accepted == Set())

  run expiryBeforeCommitTest = init.then(prepare(1, true)).then(expire)
    .then(commit(1, "ok")).expect(phase.get(1) == "expired" and writers == Set())

  run expiryDuringCommitTest = init.then(prepare(1, true)).then(commit(1, "ok"))
    .then(expire).then(finish(1))
    .expect(phase.get(1) == "expired" and writers == Set(1) and accepted == Set())
}
