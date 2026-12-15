---- MODULE SeccompProfile ----
\* Abstract decision model of the two seccomp profiles in src/seccomp_bpf.c.
\* Finite input space: profile x call kind x mmap flag/prot/fd bits.
\* Mirrors the C rules exactly:
\*   static mmap : MAP_PRIVATE|MAP_ANONYMOUS set, MAP_SHARED clear, no PROT_EXEC
\*   dynamic A   : same as static (extra flag bits such as MAP_FIXED ignored)
\*   dynamic B   : MAP_PRIVATE set, MAP_SHARED and MAP_ANONYMOUS clear,
\*                 fd != -1, never PROT_WRITE|PROT_EXEC together
\*   mprotect    : PROT_EXEC must be clear in BOTH profiles
\* Abstraction note: kernel flag bits outside the modeled mask combinations
\* (e.g. MAP_FIXED, MAP_DENYWRITE) are existentially quantified away; the
\* model checks the decision logic, not kernel ABI details.
EXTENDS Naturals

VARIABLES profile, kind, anon, shared, priv, protW, protX, fdNeg
vars == <<profile, kind, anon, shared, priv, protW, protX, fdNeg>>

Profiles == {"static", "dynamic"}
Kinds == {"ordinary", "mmap", "mprotect", "other"}
BoolSet == {TRUE, FALSE}

StaticMmapOK == priv /\ anon /\ ~shared /\ ~protX
DynamicMmapOK ==
    (priv /\ anon /\ ~shared /\ ~protX)
    \/ (priv /\ ~shared /\ ~anon /\ ~fdNeg /\ ~(protW /\ protX))
MmapOK == IF profile = "static" THEN StaticMmapOK ELSE DynamicMmapOK

Allowed ==
    CASE kind = "ordinary" -> TRUE
      [] kind = "other" -> FALSE
      [] kind = "mprotect" -> ~protX
      [] kind = "mmap" -> MmapOK

TypeOK ==
    /\ profile \in Profiles
    /\ kind \in Kinds
    /\ anon \in BoolSet
    /\ shared \in BoolSet
    /\ priv \in BoolSet
    /\ protW \in BoolSet
    /\ protX \in BoolSet
    /\ fdNeg \in BoolSet

NoAnonExec == ~(Allowed /\ kind = "mmap" /\ anon /\ protX)
NoMprotectExec == ~(Allowed /\ kind = "mprotect" /\ protX)
NoSharedMmap == ~(Allowed /\ kind = "mmap" /\ shared)
NoRwxFile == ~(Allowed /\ kind = "mmap" /\ ~anon /\ protW /\ protX)
\* Completeness guard: the loader's file-segment case must be allowed
\* under dynamic (else the model diverges from scenario 18/22 behavior).
DynamicFileExec == (profile = "dynamic" /\ kind = "mmap" /\ ~anon /\ priv
    /\ ~shared /\ ~fdNeg /\ protX /\ ~protW) => Allowed

Init ==
    /\ profile \in Profiles
    /\ kind \in Kinds
    /\ anon \in BoolSet
    /\ shared \in BoolSet
    /\ priv \in BoolSet
    /\ protW \in BoolSet
    /\ protX \in BoolSet
    /\ fdNeg \in BoolSet

Next == UNCHANGED vars

Spec == Init /\ [][Next]_vars

====
