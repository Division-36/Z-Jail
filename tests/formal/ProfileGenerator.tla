---- MODULE ProfileGenerator ----
\* Abstract decision model of seccomp-profile-generator (ADR 005).
\* The tool is a pure function from (arch, allow, deny, preset, arg-rule)
\* to either a generated profile or a named error. Finite input space:
\* three abstract syscall tokens, two architectures, preset/arg switches.
\*
\* Token roles:
\*   t_ord       ordinary syscall, present on every architecture
\*   t_probe     probing syscall (clone3-like): the ENOSYS preset returns
\*               ENOSYS for it so libc falls back instead of failing
\*   t_x64only   exists only on x86_64 (arch-conditional name)
\*
\* Cost is an abstract instruction estimate in the emitter's units
\* (2 per emitted entry, 3 per argument rule, 2 of framing). Budget is a
\* CONSTANT scaled down for TLC; the real limits are the emitter's
\* 255-jump / 4096-instruction bounds, checked the same way.
\*
\* Determinism and canonical ordering are by construction (the operators
\* below are functions); the invariants check the decision logic.
EXTENDS Naturals

CONSTANT Budget

VARIABLES arch, allowA, allowB, denySet, presetOn, argRule

Tokens == {"t_ord", "t_probe", "t_x64only"}
ProbeSet == {"t_probe"}
Arches == {"x86_64", "aarch64"}
BoolSet == {TRUE, FALSE}

PresentOn(t, a) == IF t = "t_x64only" THEN a = "x86_64" ELSE TRUE

Named(allow) ==
    allow \cup denySet \cup (IF presetOn THEN ProbeSet ELSE {})

Missing(allow) == \E t \in Named(allow): ~PresentOn(t, arch)

\* Deny wins: the effective allow set never contains a denied token.
EffAllow(allow) ==
    (allow \cup (IF presetOn THEN ProbeSet ELSE {})) \ denySet

Cnt(S) ==
      (IF "t_ord" \in S THEN 1 ELSE 0)
    + (IF "t_probe" \in S THEN 1 ELSE 0)
    + (IF "t_x64only" \in S THEN 1 ELSE 0)

Est(allow) == 2 + 2 * Cnt(EffAllow(allow)) + (IF argRule THEN 3 ELSE 0)

ResultOk(allow) == ~Missing(allow) /\ Est(allow) <= Budget

\* Nothing is emitted on error (no partial profiles).
Output(allow) == IF ResultOk(allow) THEN EffAllow(allow) ELSE {}

ActionOf(t, allow) ==
    IF t \notin EffAllow(allow) THEN "deny"
    ELSE IF presetOn /\ t \in ProbeSet THEN "enosys"
    ELSE "allow"

Allows == {allowA, allowB}

TypeOK ==
    /\ arch \in Arches
    /\ allowA \in SUBSET Tokens
    /\ allowB \in SUBSET Tokens
    /\ denySet \in SUBSET Tokens
    /\ presetOn \in BoolSet
    /\ argRule \in BoolSet

DenyWins ==
    \A allow \in Allows: \A t \in denySet: t \notin EffAllow(allow)

NoSilentDrop ==
    \A allow \in Allows:
        ResultOk(allow) =>
            \A t \in Named(allow): PresentOn(t, arch)

OversizeRefused ==
    \A allow \in Allows: Est(allow) > Budget => ~ResultOk(allow)

ErrorAtomicity ==
    \A allow \in Allows: ~ResultOk(allow) => Output(allow) = {}

Monotone ==
    (allowA \subseteq allowB /\ ResultOk(allowA) /\ ResultOk(allowB))
        => EffAllow(allowA) \subseteq EffAllow(allowB)

FallbackEnosys ==
    presetOn =>
        \A allow \in Allows: \A t \in ProbeSet:
            t \in EffAllow(allow) => ActionOf(t, allow) = "enosys"

Init ==
    /\ arch \in Arches
    /\ allowA \in SUBSET Tokens
    /\ allowB \in SUBSET Tokens
    /\ allowA \subseteq allowB
    /\ denySet \in SUBSET Tokens
    /\ presetOn \in BoolSet
    /\ argRule \in BoolSet

Next == UNCHANGED <<arch, allowA, allowB, denySet, presetOn, argRule>>

Spec == Init /\ [][Next]_<<arch, allowA, allowB, denySet, presetOn, argRule>>

====
