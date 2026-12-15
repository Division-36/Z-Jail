---- MODULE LayerOrder ----
\* Pipeline-order model of src/sandbox.c child_run.
\* Stages (stage counter): 0 start, 1 rlimits, 2 fd scrub, 3 dumpable,
\* 4 pivot_root, 5 no_new_privs, 6 capability drop, 7 seccomp, 8 exec.
\* The only skip allowed is seccomp when enforcement is configured off
\* (6 -> 8 directly). History flags record completed pivot/seccomp.
\* Invariant: reaching exec implies pivot completed, and seccomp completed
\* whenever enforcement is on. Monotonic stage growth = irreversibility.
EXTENDS Naturals

VARIABLES stage, seccompOn, pivotDone, seccompDone
vars == <<stage, seccompOn, pivotDone, seccompDone>>

BoolSet == {TRUE, FALSE}

Advance ==
    \/ /\ stage < 6
       /\ stage' = stage + 1
       /\ pivotDone' = (pivotDone \/ stage = 3)
       /\ seccompDone' = seccompDone
       /\ UNCHANGED seccompOn
    \/ /\ stage = 6 /\ seccompOn
       /\ stage' = 7
       /\ pivotDone' = pivotDone
       /\ seccompDone' = seccompDone
       /\ UNCHANGED seccompOn
    \/ /\ stage = 6 /\ ~seccompOn
       /\ stage' = 8
       /\ pivotDone' = pivotDone
       /\ seccompDone' = seccompDone
       /\ UNCHANGED seccompOn
    \/ /\ stage = 7
       /\ stage' = 8
       /\ pivotDone' = pivotDone
       /\ seccompDone' = TRUE
       /\ UNCHANGED seccompOn
    \/ /\ stage = 8
       /\ UNCHANGED vars

TypeOK ==
    /\ stage \in 0..8
    /\ seccompOn \in BoolSet
    /\ pivotDone \in BoolSet
    /\ seccompDone \in BoolSet

ExecImpliesPivot == stage = 8 => pivotDone
ExecImpliesSeccomp == (stage = 8 /\ seccompOn) => seccompDone
PivotHistory == pivotDone => stage >= 4
SeccompHistory == seccompDone => stage = 8

Init ==
    /\ stage = 0
    /\ seccompOn \in BoolSet
    /\ pivotDone = FALSE
    /\ seccompDone = FALSE

Next == Advance

Spec == Init /\ [][Next]_vars

====
