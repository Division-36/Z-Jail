#pragma once

typedef struct {
    int      nr;
    int      arch;
    uint32_t arg_idx;
    uint32_t value;
    uint32_t mask;
    uint32_t hi_zero; /* also require bits 63..32 of the arg to be zero
                         (full 64-bit check; BPF loads are 32-bit) */
    int invert;       /* 1: fail when (arg & mask) == value (inequality check) */
} seccomp_arg_rule;

typedef struct {
    int nr;
    int arch;
    int arg_count;
    seccomp_arg_rule arg_rules[6];
} seccomp_rule;

extern seccomp_rule axiom_whitelist[];
extern int axiom_whitelist_size;
extern seccomp_arg_rule axiom_arg_rules[];
extern int axiom_arg_rules_size;

/* Dynamic profile: same syscall surface plus a few informational calls, and
   mmap alternatives that let the dynamic loader map ELF segments file-backed
   while anonymous executable memory and mprotect-to-exec stay banned. */
extern seccomp_rule axiom_whitelist_dynamic[];
extern int axiom_whitelist_dynamic_size;
extern int axiom_dynamic_arg_rules_size;

int apply_whitelist(void);              /* static profile (original behavior) */
int apply_whitelist_profile(int dynamic);
int apply_pdeath_guard(void);           /* no-seccomp mode: deny prctl(PR_SET_PDEATHSIG) only */
