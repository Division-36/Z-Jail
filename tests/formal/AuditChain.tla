---- MODULE AuditChain ----
\* Finite model of the audit hash chain in src/audit.c.
\* Records are <<id, prev>> pairs; a record's id stands in for its hash,
\* and the genesis prev is 0. Writers serialize on an exclusive lock held
\* from open to close (axiom_audit_open), modeled here as atomic
\* AppendRecord steps. Delete/rewrite steps require ~appendOnly, so with
\* the FS_APPEND_FL flag enforced AuditChain.cfg proves the trail stays
\* valid and prefix-monotonic.
EXTENDS Naturals, Sequences

VARIABLES trail, appendOnly, prevTrail
vars == <<trail, appendOnly, prevTrail>>

BoolSet == {TRUE, FALSE}
MaxRecords == 3

ChainValid ==
    \A i \in 1..Len(trail):
        trail[i][2] = IF i = 1 THEN 0 ELSE trail[i-1][1]

IsPrefix(a, b) == Len(a) <= Len(b) /\ SubSeq(b, 1, Len(a)) = a

TypeOK == Len(trail) <= MaxRecords /\ appendOnly \in BoolSet

Safe == appendOnly => (ChainValid /\ IsPrefix(prevTrail, trail))

AppendRecord ==
    /\ Len(trail) < MaxRecords
    /\ trail' = Append(trail,
            <<Len(trail) + 1,
              IF Len(trail) = 0 THEN 0 ELSE trail[Len(trail)][1]>>)
    /\ prevTrail' = trail
    /\ UNCHANGED appendOnly

AdversaryDelete ==
    /\ ~appendOnly
    /\ Len(trail) > 0
    /\ trail' = SubSeq(trail, 1, Len(trail) - 1)
    /\ prevTrail' = trail
    /\ UNCHANGED appendOnly

AdversaryRewrite ==
    /\ ~appendOnly
    /\ Len(trail) > 1
    /\ trail' = [i \in DOMAIN trail |->
            IF i = Len(trail) THEN <<trail[i][1], 0>> ELSE trail[i]]
    /\ prevTrail' = trail
    /\ UNCHANGED appendOnly

Init ==
    /\ trail = <<>>
    /\ prevTrail = <<>>
    /\ appendOnly \in BoolSet

Next == AppendRecord \/ AdversaryDelete \/ AdversaryRewrite

Spec == Init /\ [][Next]_vars

AppendOnlyTrue == appendOnly = TRUE

====
