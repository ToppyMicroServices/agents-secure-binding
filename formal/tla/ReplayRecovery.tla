\* Copyright (c) 2026 ToppyMicroServices OÜ
\* SPDX-License-Identifier: Apache-2.0
--------------------------- MODULE ReplayRecovery ---------------------------
EXTENDS Naturals, FiniteSets

\* Target conditional-insert service for one key during its retention window.
\* A decision is atomic across the selected quorum. No Redis semantics here.
CONSTANTS QuarantineRestores, OneUnrepairedLoss
ASSUME /\ QuarantineRestores \in BOOLEAN
       /\ OneUnrepairedLoss \in BOOLEAN
       /\ OneUnrepairedLoss => QuarantineRestores

Nodes == {1, 2, 3}
Quorums == {q \in SUBSET Nodes : Cardinality(q) = 2}

VARIABLES leader, visible, live, marked, suspect, commits, stage
vars == <<leader, visible, live, marked, suspect, commits, stage>>

\* commits and stage are observations only. They never enable a transition.
Init ==
    /\ leader = 1
    /\ visible = Nodes
    /\ live = Nodes
    /\ marked = {}
    /\ suspect = {}
    /\ commits = 0
    /\ stage = 0

\* One endpoint's component at the next decision. Other components can
\* act in any order by choosing another leader and view at the next step.
Reconfigure ==
    /\ leader' \in Nodes
    /\ visible' \in SUBSET Nodes
    /\ leader' \in visible'
    /\ UNCHANGED <<live, marked, suspect, commits, stage>>

\* Crash and ordinary restart keep stable storage and quarantine intact.
Toggle(n) ==
    /\ live' = IF n \in live THEN live \ {n} ELSE live \cup {n}
    /\ UNCHANGED <<leader, visible, marked, suspect, commits, stage>>

\* A replacement starts from a snapshot preceding the reservation.
\* Quarantine is independent of that snapshot and survives replacements.
Restore(n) ==
    /\ n \notin live
    /\ ~OneUnrepairedLoss \/ suspect = {}
    /\ live' = live \cup {n}
    /\ marked' = marked \ {n}
    /\ suspect' = IF QuarantineRestores THEN suspect \cup {n} ELSE suspect
    /\ stage' = CASE stage = 2 /\ n = 1 -> 3
                    [] stage = 4 /\ n = 2 -> 5
                    [] OTHER -> stage
    /\ UNCHANGED <<leader, visible, commits>>

Voters == (live \cap visible) \ suspect
Available == {q \in Quorums : q \subseteq Voters /\ leader \in q}

\* Read and install the union atomically with readmission. Repair never
\* consults the observer's history, even when all three copies are empty.
Repair(n, q) ==
    /\ n \in suspect \cap visible \cap live
    /\ q \in Available
    /\ marked' = IF q \cap marked = {} THEN marked ELSE marked \cup {n}
    /\ suspect' = suspect \ {n}
    /\ stage' = CASE stage = 3 /\ n = 1 -> 4
                    [] stage = 5 /\ n = 2 -> 6
                    [] OTHER -> stage
    /\ UNCHANGED <<leader, visible, live, commits>>

\* A minority endpoint cannot make a decision using only a local copy.
Withhold ==
    /\ Available = {}
    /\ stage' = IF stage = 1 /\ leader = 1 /\ visible = {1}
                   /\ live = Nodes /\ suspect = {} THEN 2 ELSE stage
    /\ UNCHANGED <<leader, visible, live, marked, suspect, commits>>

Reserve(q) ==
    /\ q \in Available
    /\ q \cap marked = {}
    /\ marked' = marked \cup q
    /\ commits' = IF commits = 2 THEN 2 ELSE commits + 1
    /\ stage' = IF stage = 0 /\ leader = 1 /\ q = {1, 2} THEN 1 ELSE stage
    /\ UNCHANGED <<leader, visible, live, suspect>>

Duplicate(q) ==
    /\ q \in Available
    /\ q \cap marked # {}
    /\ stage' = IF stage = 6 /\ leader = 3 /\ q = {2, 3} THEN 7 ELSE stage
    /\ UNCHANGED <<leader, visible, live, marked, suspect, commits>>

Next ==
    \/ Reconfigure
    \/ Withhold
    \/ \E n \in Nodes : Toggle(n) \/ Restore(n)
    \/ \E q \in Quorums :
        \/ Reserve(q) \/ Duplicate(q)
        \/ \E n \in Nodes : Repair(n, q)

Spec == Init /\ [][Next]_vars

TypeInvariant ==
    /\ leader \in visible
    /\ visible \subseteq Nodes
    /\ live \subseteq Nodes
    /\ marked \subseteq Nodes
    /\ suspect \subseteq Nodes
    /\ commits \in 0..2
    /\ stage \in 0..7

QuarantineInvariant == marked \cap suspect = {}
SingleUseInvariant == commits <= 1
QuorumRetentionInvariant ==
    commits > 0 => \A q \in Quorums : q \cap suspect = {} => q \cap marked # {}

\* Separate assertions for physical retention and the positive witness.
NoMarkLoss == commits = 0 \/ marked # {}
NoRecoveryWitness == stage # 7
=============================================================================
