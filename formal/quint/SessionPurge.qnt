// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

// SSOT §18.1 KV-05. Aggregate generation-level confirmations from
// SessionKV. A second allocation races the session-wide purge. An
// unreconciled inventory cannot justify immediate confirmation.
module SessionPurge {
  type Entry = { session: int, generation: int }
  pure val first = { session: 1, generation: 1 }
  pure val second = { session: 1, generation: 2 }
  pure val neighbor = { session: 2, generation: 1 }
  pure val stale = { session: 1, generation: 0 }
  pure val ours = Set(first, second)

  // Durable inventory includes in-flight fills. Completions can arrive
  // in either order. The controller may restart before reporting success.
  var inventory: Set[Entry]
  var pending: Set[Entry]
  var status: str
  var online: bool
  var verified: bool
  // History only. Neither observation drives the controller.
  var atPurge: Set[Entry]
  var confirmed: Set[Entry]

  action start(hasFirst: bool, inventoryVerified: bool): bool = all {
    inventory' = if (hasFirst) Set(first, neighbor) else Set(neighbor),
    pending' = Set(), status' = "open", online' = true, verified' = inventoryVerified,
    atPurge' = Set(), confirmed' = Set(),
  }

  action init = {
    nondet hasFirst = Bool.oneOf()
    nondet inventoryVerified = Bool.oneOf()
    start(hasFirst, inventoryVerified)
  }

  action allocate = all {
    online, verified, status == "open", not(inventory.contains(second)),
    inventory' = inventory.union(Set(second)),
    pending' = pending, status' = status, online' = online, verified' = verified,
    atPurge' = atPurge, confirmed' = confirmed,
  }

  // A trusted, authorized purge of session 1 closes admission and
  // takes a verified snapshot when available. Retries keep the target.
  action purge: bool = {
    val outstanding = inventory.filter(e => e.session == 1)
    all {
      online,
      pending' = if (status == "open" and verified) outstanding else pending,
      status' = if (status == "open") {
        if (verified and outstanding == Set()) "confirmed" else "pending"
      } else status,
      atPurge' = if (status == "open") inventory.intersect(ours) else atPurge,
      inventory' = inventory, online' = online, verified' = verified, confirmed' = confirmed,
    }
  }

  // Verification supplies a complete durable inventory. The closed
  // admission gate prevents new generations while the controller waits.
  action reconcile: bool = {
    val outstanding = inventory.filter(e => e.session == 1)
    all {
      online, not(verified),
      pending' = if (status == "pending") outstanding else pending,
      status' = if (status == "pending" and outstanding == Set()) "confirmed" else status,
      inventory' = inventory, online' = online, verified' = true,
      atPurge' = atPurge, confirmed' = confirmed,
    }
  }

  // Authentication is checked separately in Tamarin. Here a matched
  // receipt means every copy of that generation has been destroyed.
  action receive(entry: Entry): bool = {
    val accept = pending.contains(entry)
    val rest = if (accept) pending.exclude(Set(entry)) else pending
    all {
      online, verified, status == "pending",
      inventory' = if (accept) inventory.exclude(Set(entry)) else inventory,
      pending' = rest, status' = if (rest == Set()) "confirmed" else status,
      confirmed' = if (atPurge.contains(entry)) confirmed.union(Set(entry)) else confirmed,
      atPurge' = atPurge, online' = online, verified' = verified,
    }
  }

  // Suspend and recover with the same durable state, never an empty one.
  action toggle = all {
    status == "pending", online' = not(online),
    inventory' = inventory, pending' = pending, status' = status, verified' = verified,
    atPurge' = atPurge, confirmed' = confirmed,
  }

  action step = any {
    allocate, purge, reconcile, toggle,
    { nondet e = Set(first, second, neighbor, stale).oneOf()
      receive(e) },
  }

  val isolatedPurge = inventory.contains(neighbor) and pending.subseteq(ours)
  val closedInventory = status != "open" implies
    (pending == (if (verified) atPurge.exclude(confirmed) else Set()) and
     inventory == atPurge.exclude(confirmed).union(Set(neighbor)))
  val completePurge = status == "confirmed" implies
    (verified and confirmed == atPurge and pending == Set() and inventory == Set(neighbor))
  val unverifiedInventoryStaysPending = not(verified) implies
    (status != "confirmed" and pending == Set() and confirmed == Set())

  run aggregateTest = start(true, true).then(allocate).then(purge).then(receive(second))
    .then(toggle).then(toggle).then(purge).then(receive(second))
    .then(receive(neighbor)).then(receive(stale))
    .expect(status == "pending" and pending == Set(first))
    .then(receive(first)).then(purge)
    .expect(status == "confirmed" and inventory == Set(neighbor))

  run purgeFirstTest = start(true, true).then(purge).then(receive(second))
    .expect(pending == Set(first)).then(receive(first))
    .expect(status == "confirmed" and confirmed == Set(first))

  run knownEmptyTest = start(false, true).then(purge)
    .expect(status == "confirmed" and inventory == Set(neighbor))

  run unknownEmptyTest = start(false, false).then(purge).then(purge)
    .expect(status == "pending" and confirmed == Set()).then(reconcile)
    .expect(status == "confirmed" and inventory == Set(neighbor))

  run unknownNonemptyTest = start(true, false).then(purge).then(reconcile)
    .expect(status == "pending" and pending == Set(first)).then(receive(first))
    .expect(status == "confirmed" and confirmed == Set(first))
}
