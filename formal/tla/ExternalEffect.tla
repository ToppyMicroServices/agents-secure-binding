\* Copyright (c) 2026 ToppyMicroServices OÜ
\* SPDX-License-Identifier: Apache-2.0
------------------------- MODULE ExternalEffect ---------------------------
EXTENDS Naturals

\* One admitted operation with a fixed (scope, identifier, request digest).
\* Journal follows the conservative recovery rule. Atomic and Plain compare
\* two receiver contracts for a hypothetical durable command queue.
CONSTANT Mode
ASSUME Mode \in {"Journal", "Atomic", "Plain"}
Queued == Mode # "Journal"

VARIABLES journal, worker, receipt, deliveries, effects
vars == <<journal, worker, receipt, deliveries, effects>>

\* The journal and the provider's matching receipt survive worker crashes.
\* deliveries and effects are independent observations. No protocol decision
\* reads them. Capping at 2 preserves the distinction 0, 1, or at least 2.
Inc(n) == IF n = 0 THEN 1 ELSE 2

Init ==
    /\ journal = "ADMITTED"
    /\ worker = "IDLE"
    /\ receipt = FALSE
    /\ deliveries = 0
    /\ effects = 0

\* In queue modes, this same durable transition publishes one authorized
\* command. RUNNING is sufficient to recover it. In Journal mode it records
\* the start before the worker makes the single external call.
Start ==
    /\ journal = "ADMITTED"
    /\ journal' = "RUNNING"
    /\ worker' = "READY"
    /\ UNCHANGED <<receipt, deliveries, effects>>

\* A delivery reaches the receiver. Only Atomic consults the durable receipt
\* before applying. The effect and matching receipt commit in one step.
\* REPLIED is volatile. The caller has no durable result yet.
Deliver ==
    /\ worker = "READY"
    /\ worker' = "REPLIED"
    /\ deliveries' = Inc(deliveries)
    /\ effects' = IF Mode = "Atomic" /\ receipt THEN effects ELSE Inc(effects)
    /\ receipt' = TRUE
    /\ UNCHANGED journal

\* Failure before delivery or after receipt creation but before local commit.
\* Both leave identical sender state. The receiver may already have applied.
Crash ==
    /\ worker \in {"READY", "REPLIED"}
    /\ worker' = "OFFLINE"
    /\ UNCHANGED <<journal, receipt, deliveries, effects>>

Restart ==
    /\ worker = "OFFLINE"
    /\ journal' = IF Queued THEN "RUNNING" ELSE "UNKNOWN"
    /\ worker' = IF Queued THEN "READY" ELSE "IDLE"
    /\ UNCHANGED <<receipt, deliveries, effects>>

RecordReply ==
    /\ worker = "REPLIED"
    /\ worker' = "IDLE"
    /\ journal' = "DONE"
    /\ UNCHANGED <<receipt, deliveries, effects>>

\* An authorized lookup obtains positive evidence from the provider.
\* Missing evidence never authorizes execution. The caller cannot read
\* the effect counter. No fresh call is issued from UNKNOWN.
Reconcile ==
    /\ journal = "UNKNOWN"
    /\ receipt
    /\ journal' = "DONE"
    /\ UNCHANGED <<worker, receipt, deliveries, effects>>

Next == Start \/ Deliver \/ Crash \/ Restart \/ RecordReply \/ Reconcile
Spec == Init /\ [][Next]_vars

\* Repeated failures may interrupt delivery and persistence. Recurring
\* delivery and reply opportunities eventually succeed under strong fairness.
RecoverySpec ==
    /\ Spec
    /\ WF_vars(Start)
    /\ WF_vars(Restart)
    /\ WF_vars(Reconcile)

FairSpec == RecoverySpec /\ SF_vars(Deliver) /\ SF_vars(RecordReply)
WeakSpec == RecoverySpec /\ WF_vars(Deliver) /\ WF_vars(RecordReply)

TypeInvariant ==
    /\ journal \in {"ADMITTED", "RUNNING", "UNKNOWN", "DONE"}
    /\ worker \in {"IDLE", "READY", "REPLIED", "OFFLINE"}
    /\ receipt \in BOOLEAN
    /\ deliveries \in 0..2
    /\ effects \in 0..2

OutcomeInvariant ==
    /\ (journal = "DONE" => receipt /\ effects = 1)
    /\ (receipt <=> effects > 0)
    /\ (journal = "RUNNING" <=> worker # "IDLE")
    /\ effects <= deliveries

NoDuplicateInvariant == effects <= 1
SingleCallInvariant == Mode = "Journal" => deliveries <= 1

EventuallyApplied == <>(effects > 0)
EventuallyConfirmed == <>(journal = "DONE")
AppliedIsRecovered == [](effects > 0 => <>(journal = "DONE"))

\* Reachability control. TLC must refute this on the atomic queue.
NoRecoveredRedelivery ==
    ~(journal = "DONE" /\ deliveries = 2 /\ effects = 1)
=============================================================================
