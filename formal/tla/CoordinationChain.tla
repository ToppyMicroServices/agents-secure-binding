\* Copyright (c) 2026 ToppyMicroServices OÜ
\* SPDX-License-Identifier: Apache-2.0
-------------------------- MODULE CoordinationChain --------------------------
EXTENDS Naturals, FiniteSets
CONSTANT None

\* Finite target composition. A routing gateway observes a Human-facing
\* gateway Actor. The latter submits a delegation for an accountable Human.
\* Signed inputs below are authenticated facts, not interpretations of bytes.
ParentScope == {"read", "write"}
Rights == {{"read"}, {"write"}, ParentScope, {"read", "admin"}}
Delegation(s) ==
    [kind |-> "delegate", participant |-> "alice", event |-> "e",
     parent |-> "p", revision |-> 1, target |-> "bob", child |-> "c",
     requested |-> s, decision |-> "d"]
Recovery(s) ==
    [kind |-> "recover", participant |-> "alice", event |-> "e",
     original |-> Delegation(s)]

\* A request tuple stands for its canonical digest. Changing any component
\* changes the digest. A proof authenticates one grant on a channel.
RouteChannel(n) == <<"verifier-router", n>>
HolderChannel(n) == <<"router-actor", n>>
RouteNonce(n) == <<"route", n>>
HolderNonce(n) == <<"holder", n>>
Evidence(req, actor, n) ==
    LET grant == [actor |-> actor, aud |-> "realm-A", detail |-> req]
        route == [hop |-> "router", peer |-> actor, aud |-> "realm-A",
                  grant |-> grant, context |-> req,
                  channel |-> RouteChannel(n), nonce |-> RouteNonce(n),
                  observedChannel |-> HolderChannel(n), observedNonce |-> HolderNonce(n)]
    IN [request |-> req, grant |-> grant, route |-> route,
        holder |-> [signer |-> actor, grant |-> grant, context |-> req,
                   channel |-> HolderChannel(n), nonce |-> HolderNonce(n)]]
Variants(a) ==
    {a, [a EXCEPT !.grant.aud = "realm-B"],
        [a EXCEPT !.grant.detail.event = "other"],
        [a EXCEPT !.route.aud = "realm-B"],
        [a EXCEPT !.route.hop = "another-router"],
        [a EXCEPT !.route.peer = "router"],
        [a EXCEPT !.route.grant.actor = "other"],
        [a EXCEPT !.route.context.event = "other"],
        [a EXCEPT !.route.channel = RouteChannel(@[2] - 1)],
        [a EXCEPT !.route.observedChannel = HolderChannel(@[2] - 1)],
        [a EXCEPT !.route.observedNonce = HolderNonce(@[2] - 1)],
        [a EXCEPT !.route.nonce = RouteNonce(@[2] - 1)],
        [a EXCEPT !.holder.nonce = HolderNonce(@[2] - 1)],
        [a EXCEPT !.holder.signer = "router"],
        [a EXCEPT !.holder.grant.actor = "other"],
        [a EXCEPT !.holder.context.event = "other"],
        [a EXCEPT !.holder.channel = HolderChannel(@[2] - 1)]}
Decision(s) ==
    [id |-> "d", parent |-> "p", child |-> "c", from |-> "alice",
     to |-> "bob", source |-> ParentScope, delegated |-> s, result |-> "Permit"]
Decisions(s) ==
    LET d == Decision(s)
    IN {d, [d EXCEPT !.id = "other"], [d EXCEPT !.to = "carol"],
           [d EXCEPT !.delegated = {"read"}], [d EXCEPT !.source = {"admin"}]}
       \cup {[d EXCEPT !.result = r] : r \in {"Deny","Indeterminate","NotApplicable"}}

\* At most one changed input family in a single attempt. Rights and local
\* invalidation vary independently. Both relays below are valid Actors.
Execute(s) == Evidence(Delegation(s), "relay", 1)
First ==
    UNION {{[a |-> v, d |-> Decision(s)] : v \in Variants(Execute(s))}
           \cup {[a |-> Execute(s), d |-> q] : q \in Decisions(s)}
           \cup {[a |-> Evidence([Delegation(s) EXCEPT !.participant = "eve"],
                                  "relay", 1), d |-> Decision(s)]}
           : s \in Rights}
Second(s) ==
    LET r == Recovery(s)
    IN Variants(Evidence(r, "relay", 2))
       \cup {Evidence([r EXCEPT !.participant = "eve"], "relay", 2),
             Evidence([r EXCEPT !.event = "other"], "relay", 2),
             Evidence(r, "relay2", 2), Evidence(Delegation(s), "relay", 2),
             Evidence([Delegation(s) EXCEPT !.revision = 2], "relay", 2)}
       \cup {Evidence(Recovery(t), "relay", 2) : t \in Rights}

Parent(status, mayDelegate) ==
    [id |-> "p", revision |-> 1, status |-> status, owner |-> "alice",
     mayDelegate |-> mayDelegate, scope |-> ParentScope]
Parents == {Parent("accepted", TRUE), Parent("offered", TRUE), Parent("accepted", FALSE)}

VARIABLES phase, input, policy, invalid, attempt, parent, marks, routes, child, edge,
          stored, returned, commits, checks, disclosed, invalidAtCheck, competing
vars == <<phase, input, policy, invalid, attempt, parent, marks, routes, child, edge,
          stored, returned, commits, checks, disclosed, invalidAtCheck, competing>>
database == <<parent, marks, routes, child, edge, stored>>
history == <<commits, checks, disclosed, invalidAtCheck, competing>>
Conditions == {"live", "revoked", "expired", "participant-inactive"}
Init ==
    /\ phase = "checking"
    /\ \E x \in First : input = x.a /\ policy = x.d
    /\ invalid = "live"
    /\ attempt = 1 /\ parent \in Parents
    /\ marks = {} /\ routes = {}
    /\ child = None /\ edge = None /\ stored = None
    /\ returned = None
    /\ commits = 0 /\ checks = 0 /\ disclosed = FALSE
    /\ competing = {}
    /\ invalidAtCheck = "live"

\* Invalidation is local and monotone per attempt. It may happen after
\* authentication or after delegation policy evaluation but before commit.
Invalidate ==
    /\ phase \in {"checking", "deciding", "prepared"}
    /\ invalid = "live"
    /\ invalid' \in Conditions \ {"live"}
    /\ UNCHANGED <<phase,input,policy,attempt,database,returned,history>>

Authentic ==
    /\ input.request.participant \in {"alice", "eve"}
    /\ input.grant.actor \in {"relay", "relay2"}
    /\ input.grant.aud = "realm-A" /\ input.grant.detail = input.request
    /\ input.route.hop = "router" /\ input.route.peer = input.grant.actor
    /\ input.route.aud = input.grant.aud /\ input.route.grant = input.grant
    /\ input.route.context = input.request /\ input.holder.context = input.request
    /\ input.holder.signer = input.grant.actor /\ input.holder.grant = input.grant
    /\ input.route.channel = RouteChannel(attempt) /\ input.route.nonce = RouteNonce(attempt)
    /\ input.route.observedChannel = HolderChannel(attempt)
    /\ input.route.observedNonce = HolderNonce(attempt)
    /\ input.holder.channel = input.route.observedChannel
    /\ input.holder.nonce = input.route.observedNonce

Check ==
    /\ phase = "checking"
    /\ phase' = IF Authentic /\ invalid = "live" THEN "deciding" ELSE "denied"
    /\ UNCHANGED <<input,policy,invalid,attempt,database,returned,history>>

CanDelegate ==
    LET r == input.request IN
    /\ stored = None /\ r.revision = parent.revision /\ r.participant = parent.owner
    /\ r.parent = parent.id /\ parent.status = "accepted" /\ parent.mayDelegate
    /\ policy.result = "Permit" /\ policy.id = r.decision
    /\ policy.parent = r.parent /\ policy.child = r.child
    /\ policy.from = r.participant /\ policy.to = r.target
    /\ policy.source = parent.scope /\ policy.delegated = r.requested
    /\ policy.delegated \subseteq policy.source
CanDisclose ==
    IF stored = None THEN FALSE ELSE
    /\ input.request.original = stored.digest /\ input.request.event = stored.event
    /\ input.request.participant = stored.human /\ input.grant.actor = stored.actor
Decide ==
    /\ phase = "deciding"
    /\ phase' = IF invalid = "live" /\
                   (IF input.request.kind = "delegate" THEN CanDelegate ELSE CanDisclose)
                THEN "prepared" ELSE "denied"
    /\ UNCHANGED <<input,policy,invalid,attempt,database,returned,history>>

\* Another transaction can win either reservation between preparation and
\* commit. Only the colliding keys are visible in this projection. Record
\* them independently so they cannot count as this request's reservations.
CompetingUse ==
    /\ phase = "prepared"
    /\ input.holder.nonce \notin marks /\ input.route.nonce \notin routes
    /\ \E keys \in (SUBSET {input.holder.nonce, input.route.nonce}) \ {{}} :
         /\ marks' = marks \cup (keys \cap {input.holder.nonce})
         /\ routes' = routes \cup (keys \cap {input.route.nonce})
         /\ competing' = competing \cup keys
    /\ UNCHANGED <<phase,input,policy,invalid,attempt,parent,child,edge,
                   stored,returned,commits,checks,disclosed,invalidAtCheck>>

\* The durable transaction serializes the final eligibility decision, both
\* replay reservations and application writes. No ghost history enables it.
Commit ==
    /\ phase = "prepared"
    /\ LET ok == invalid = "live" /\ input.holder.nonce \notin marks
                 /\ input.route.nonce \notin routes
           write == ok /\ input.request.kind = "delegate"
           read == ok /\ input.request.kind = "recover"
       IN /\ phase' = IF write THEN "committed" ELSE IF read THEN "recovered" ELSE "aborted"
          /\ marks' = IF ok THEN marks \cup {input.holder.nonce} ELSE marks
          /\ routes' = IF ok THEN routes \cup {input.route.nonce} ELSE routes
          /\ parent' = IF write THEN [parent EXCEPT !.revision = @ + 1] ELSE parent
          /\ child' = IF write THEN [status |-> "offered", owner |-> input.request.target,
                                     scope |-> input.request.requested] ELSE child
          /\ edge' = IF write THEN policy ELSE edge
          /\ stored' = IF write THEN [digest |-> input.request, event |-> input.request.event,
                        human |-> input.request.participant, actor |-> input.grant.actor,
                        peer |-> input.route.hop, proof |-> input.holder.nonce,
                        assurance |-> "gateway-asserted-for-human"] ELSE stored
          /\ returned' = IF read THEN stored ELSE returned
          /\ commits' = IF write THEN commits + 1 ELSE commits
          /\ checks' = IF ok THEN checks + 1 ELSE checks
          /\ disclosed' = read
          /\ invalidAtCheck' = IF ok THEN invalid ELSE invalidAtCheck
    /\ UNCHANGED <<input,policy,invalid,attempt,competing>>

\* Commit survives loss of the first response and restart. The new
\* authorization is independent of the expired or lost execution proof.
StartAgain ==
    /\ phase = "committed"
    /\ phase' = "checking"
    /\ attempt' = 2 /\ input' \in Second(child.scope)
    /\ UNCHANGED <<policy,invalid,database,returned,history>>
Next == Invalidate \/ Check \/ Decide \/ CompetingUse \/ Commit \/ StartAgain
Spec == Init /\ [][Next]_vars

ParentResponsibilityInvariant ==
    IF commits = 0 THEN parent \in Parents
    ELSE parent = [Parent("accepted", TRUE) EXCEPT !.revision = 2]
AtomicDelegationInvariant ==
    IF parent.revision = 1 THEN child = None /\ edge = None /\ stored = None /\ marks \ competing = {}
    ELSE /\ parent.revision = 2 /\ child.status = "offered" /\ child.owner = "bob"
         /\ edge = Decision(child.scope) /\ stored.digest = Delegation(child.scope)
         /\ stored.event = "e" /\ stored.proof = HolderNonce(1) /\ HolderNonce(1) \in marks
AttenuationInvariant ==
    child # None => child.scope \subseteq ParentScope
AttributionInvariant ==
    stored # None => (stored.human = "alice" /\ stored.actor = "relay"
                       /\ stored.peer = "router" /\ stored.assurance = "gateway-asserted-for-human")
LocalEligibilityInvariant ==
    invalidAtCheck = "live"
ReplayInvariant ==
    /\ commits = parent.revision - 1 /\ commits \in 0..1
    /\ competing \subseteq (marks \cup routes)
    /\ Cardinality(marks \ competing) = checks /\ Cardinality(routes \ competing) = checks
    /\ marks \ competing = {HolderNonce(n) : n \in 1..checks}
    /\ routes \ competing = {RouteNonce(n) : n \in 1..checks}
    /\ checks = commits + (IF disclosed THEN 1 ELSE 0)
BoundInputsInvariant ==
    phase \in {"committed", "recovered"} =>
       input = Evidence(input.request, "relay", IF phase = "committed" THEN 1 ELSE 2)
RecoveryInvariant ==
    IF disclosed THEN /\ phase = "recovered" /\ returned = stored
                      /\ input.request = Recovery(child.scope)
                      /\ input.grant.actor = stored.actor /\ checks = 2
    ELSE returned = None

\* False properties used only in separate reachability runs.
NoRecovery == ~(phase = "recovered" /\ child.scope = {"read"})
NoLateDenial == ~(phase = "aborted" /\ invalid = "revoked"
                  /\ attempt = 2 /\ input = Evidence(Recovery({"read"}), "relay", 2))
NoExpansionDenial == ~(phase = "denied" /\ invalid = "live" /\ parent = Parent("accepted", TRUE)
                       /\ input = Execute({"read","admin"}) /\ policy = Decision({"read","admin"}))
NoHolderConflict == ~(phase = "aborted" /\ invalid = "live" /\ competing = {HolderNonce(1)})
NoRouteConflict == ~(phase = "aborted" /\ invalid = "live" /\ competing = {RouteNonce(2)})
=============================================================================
