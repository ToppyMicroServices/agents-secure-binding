# O08: reopen the unchanged local journal (synthetic follow-up)

Frozen criteria on top of 7c8c8d8d9c3c26d6b8526e159652515d88dfc956. Keep the original pilot and scope controls separate.

Use the same U, R and K action sequences, trusted in-memory policy, signer, stable operation IDs, original capabilities, loopback mTLS and independent append-only outbox. Run both confirm-each and scoped-prior policies. Every exchange uses a fresh challenge/proof. No new approval, policy modification or reissue is introduced at the reopen boundary. Keep the original U/R/K interruption and renewal rules.

| Sequence | Reopen boundary | HTTP statuses | Store Run calls | Actual dispatch/outbox increments |
| --- | --- | --- | --- | --- |
| U | after changed-resource denial, before original use | 403, 200 | 0, 1 | 0, 1 |
| R | after pre-admission interruption and wider retry denial, before original use | 503, 403, 200 | 1, 0, 1 | 0, 0, 1 |
| K | after original committed use, before second operation using reissued capability | 200, 409, 200 | 1, 1, 1 | 1, 0, 1 |

Open the same private directory with OpenDurableStore and verify the new store object is distinct. Rewire the fixture and service's counting wrapper to the new object. Read parsed state.json independently before/after reopen; require both semantic and exact byte equality, and unchanged outbox bytes/calls at the boundary. U/R require no original mandate-use entry or record before and after reopen; original cap/op unchanged then successfully commit exactly once. K must retain the original mandate-use entry and exact succeeded receipt; second operation must not acquire a record or another use; renewed mandate has separate use. At shutdown verify full outbox, original and renewal receipts, and exact complete application-mandate use map/operation records. Proof reservation entries are separate; compare full persisted journal across reopen, and require original prompt/authorization/challenge and use counts unchanged across full traces via the existing scoreScope oracle. No extra dispatch/outbox in gaps, reopening or shutdown. Require all six sequences and independent non-author replay on fixed commit. No crash, power loss, rollback, distributed, new authority, policy or provider claim.
