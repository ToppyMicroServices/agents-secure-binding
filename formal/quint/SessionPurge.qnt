// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

// SSOT §18.1 KV-05. Aggregate generation-level confirmations from
// SessionKV. A second allocation races the session-wide purge.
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
  // History only. Neither observation drives the controller.
  var atPurge: Set[Entry]
  var confirmed: Set[Entry]

  action init = all {
    inventory' = Set(first, neighbor), pending' = Set(),
    status' = "open", online' = true, atPurge' = Set(), confirmed' = Set(),
  }

  action allocate = all {
    online, status == "open",
    inventory' = inventory.union(Set(second)),
    pending' = pending, status' = status, online' = online,
    atPurge' = atPurge, confirmed' = confirmed,
  }

  // A trusted, authorized purge of session 1 closes admission and
  // snapshots the target set in a single transition. Retries keep it.
  action purge = all {
    online,
    pending' = if (status == "open") inventory.filter(e => e.session == 1) else pending,
    status' = if (status == "open") "pending" else status,
    atPurge' = if (status == "open") inventory.intersect(ours) else atPurge,
    inventory' = inventory, online' = online, confirmed' = confirmed,
  }

  // Authentication is checked separately in Tamarin. Here a matched
  // receipt means every copy of that generation has been destroyed.
  action receive(entry: Entry): bool = {
    val accept = pending.contains(entry)
    val rest = if (accept) pending.exclude(Set(entry)) else pending
    all {
      online, status == "pending",
      inventory' = if (accept) inventory.exclude(Set(entry)) else inventory,
      pending' = rest, status' = if (rest == Set()) "confirmed" else status,
      confirmed' = if (atPurge.contains(entry)) confirmed.union(Set(entry)) else confirmed,
      atPurge' = atPurge, online' = online,
    }
  }

  // Suspend and recover with the same durable state, never an empty one.
  action toggle = all {
    status == "pending", online' = not(online),
    inventory' = inventory, pending' = pending, status' = status,
    atPurge' = atPurge, confirmed' = confirmed,
  }

  action step = any {
    allocate, purge, toggle,
    { nondet e = Set(first, second, neighbor, stale).oneOf()
      receive(e) },
  }

  val isolatedPurge = inventory.contains(neighbor) and pending.subseteq(ours)
  val closedInventory = status != "open" implies
    (pending == atPurge.exclude(confirmed) and inventory == pending.union(Set(neighbor)))
  val completePurge = status == "confirmed" implies
    (confirmed == atPurge and pending == Set() and inventory == Set(neighbor))

  run aggregateTest = init.then(allocate).then(purge).then(receive(second))
    .then(toggle).then(toggle).then(purge).then(receive(second))
    .then(receive(neighbor)).then(receive(stale))
    .expect(status == "pending" and pending == Set(first))
    .then(receive(first)).then(purge)
    .expect(status == "confirmed" and inventory == Set(neighbor))

  run purgeFirstTest = init.then(purge).then(receive(second))
    .expect(pending == Set(first)).then(receive(first))
    .expect(status == "confirmed" and confirmed == Set(first))
}
