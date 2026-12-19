\* Copyright (c) 2026 ToppyMicroServices OÜ
\* SPDX-License-Identifier: Apache-2.0
--------------------- MODULE RevocationVisibility ---------------------------
EXTENDS Naturals

\* One monotonic disablement of a shared signing key. Each verifier has
\* a different valid attempt with its own confirmed replay reservation.
\* "online" performs an authoritative read before a separate release.
\* "serialized" orders the final decision itself with revocation.
V == {1, 2}
Modes == {"snapshot", "online", "serialized"}
VARIABLES mode, revoked, connected, notified, phase, lateReads, lateReturns,
          readsAfterNotice, offlineLateReads
vars == <<mode, revoked, connected, notified, phase, lateReads, lateReturns,
          readsAfterNotice, offlineLateReads>>

Init ==
    /\ mode \in Modes
    /\ revoked = FALSE
    /\ connected = V
    /\ notified = {}
    /\ phase = [v \in V |-> "waiting"]
    /\ lateReads = {}
    /\ lateReturns = {}
    /\ readsAfterNotice = {}
    /\ offlineLateReads = {}

Toggle(v) ==
    /\ connected' = IF v \in connected THEN connected \ {v} ELSE connected \cup {v}
    /\ UNCHANGED <<mode, revoked, notified, phase, lateReads, lateReturns,
                   readsAfterNotice, offlineLateReads>>

Revoke ==
    /\ ~revoked
    /\ revoked' = TRUE
    /\ UNCHANGED <<mode, connected, notified, phase, lateReads, lateReturns,
                   readsAfterNotice, offlineLateReads>>

Deliver(v) ==
    /\ revoked /\ v \in connected \ notified
    /\ notified' = notified \cup {v}
    /\ UNCHANGED <<mode, revoked, connected, phase, lateReads, lateReturns,
                   readsAfterNotice, offlineLateReads>>

\* A functioning local snapshot may lag. An unreachable online source
\* produces an error. A decision consumes no observations from the histories.
Read(v) ==
    LET ok == IF mode = "snapshot" THEN v \notin notified
              ELSE v \in connected /\ ~revoked
    IN  /\ phase[v] = "waiting"
        /\ phase' = [phase EXCEPT ![v] = IF ok THEN "cleared" ELSE "denied"]
        /\ lateReads' = IF ok /\ revoked THEN lateReads \cup {v} ELSE lateReads
        /\ offlineLateReads' = IF ok /\ revoked /\ v \notin connected
                               THEN offlineLateReads \cup {v} ELSE offlineLateReads
        /\ readsAfterNotice' = IF ok /\ v \in notified
                               THEN readsAfterNotice \cup {v} ELSE readsAfterNotice
        /\ UNCHANGED <<mode, revoked, connected, notified, lateReturns>>

Decide(v) ==
    LET ok == mode # "serialized" \/ (v \in connected /\ ~revoked)
    IN  /\ phase[v] = "cleared"
        /\ phase' = [phase EXCEPT ![v] = IF ok THEN "accepted" ELSE "denied"]
        /\ lateReturns' = IF ok /\ revoked THEN lateReturns \cup {v} ELSE lateReturns
        /\ UNCHANGED <<mode, revoked, connected, notified, lateReads, readsAfterNotice,
                       offlineLateReads>>

Next == Revoke \/ \E v \in V : Toggle(v) \/ Deliver(v) \/ Read(v) \/ Decide(v)
Spec == Init /\ [][Next]_vars
FairSpec == Spec /\ \A v \in V : WF_vars(Deliver(v))

TypeInvariant ==
    /\ mode \in Modes /\ revoked \in BOOLEAN
    /\ connected \subseteq V /\ notified \subseteq V
    /\ phase \in [V -> {"waiting", "cleared", "denied", "accepted"}]
    /\ lateReads \subseteq V /\ lateReturns \subseteq V /\ readsAfterNotice \subseteq V
    /\ offlineLateReads \subseteq lateReads
LocalCutoffInvariant == readsAfterNotice = {}
OnlineReadInvariant == mode # "snapshot" => lateReads = {}
SerializedDecisionInvariant == mode = "serialized" => lateReturns = {}
EventualVisibility == revoked ~> (notified = V)
AfterStableRecovery == (<>[](connected = V)) => EventualVisibility

\* Deliberately overstrong claims. The runner requires specific witnesses.
InstantVisibility == revoked => notified = V
NoDivergence ==
    ~(mode = "snapshot" /\ notified = {1} /\ connected = {1} /\
      phase[1] = "denied" /\ phase[2] = "accepted" /\ 2 \in offlineLateReads)
EvenWithoutContact == (<>[](2 \notin connected)) => EventualVisibility
OnlineDecisionCutoff == mode = "online" => lateReturns = {}
NoSerializedSuccess == ~(mode = "serialized" /\ \A v \in V : phase[v] = "accepted")
=============================================================================
