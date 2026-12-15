---- MODULE AuditChain ----
\* Finite model of the audit hash chain in src/audit.c.
\* Records are abstract <<id, prev>> pairs; the hash of record i is
\* represented by its id (perfect-hash abstraction), genesis prev = 0.
\* Honest conditional property: WHILE the append-only flag is enforced the
\* adversary actions (delete/rewrite) are disabled and the trail stays a
\* valid, monotonically growing chain. With appendOnly = FALSE a TLC
\* counterexample exists (see AuditChainCounterexample.cfg) — that residual
\* (root / CAP_LINUX_IMMUTABLE) is documented in docs/AUDIT_SCHEMA.md.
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

\* Unconditional form, used only by AuditChainCounterexample.cfg to
\* demonstrate the documented residual when the flag is cleared.
ChainAlwaysValid == ChainValid /\ IsPrefix(prevTrail, trail)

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
AppendOnlyFalse == appendOnly = FALSE

====
