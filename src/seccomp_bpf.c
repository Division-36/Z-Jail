#include "z_jail.h"

#undef BPF_STMT
#undef BPF_JUMP
#define BPF_STMT(code, k) \
    ((struct sock_filter){ (unsigned short)(code), 0, 0, (unsigned int)(k) })
#define BPF_JUMP(code, k, jt, jf) \
    ((struct sock_filter){ (unsigned short)(code), (unsigned char)(jt), (unsigned char)(jf), (unsigned int)(k) })

seccomp_rule axiom_whitelist[] = {
    {.nr = 0,   .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 1,   .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 257, .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 3,   .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 8,   .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 12,  .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 9,   .arch = AUDIT_ARCH_X86_64, .arg_count = 2,
     .arg_rules = {
        {.nr=9, .arch=AUDIT_ARCH_X86_64, .arg_idx=3, .value=0x22, .mask=0},
        {.nr=9, .arch=AUDIT_ARCH_X86_64, .arg_idx=2, .value=0x0, .mask=0x4},
     }},
    {.nr = 11,  .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 59,  .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 231, .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 13,  .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 14,  .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 15,  .arch = AUDIT_ARCH_X86_64, .arg_count = 0}, /* rt_sigreturn: handler return */
    {.nr = 318, .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 228, .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 5,   .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 158, .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 10,  .arch = AUDIT_ARCH_X86_64, .arg_count = 1,
     .arg_rules = {
        {.nr=10, .arch=AUDIT_ARCH_X86_64, .arg_idx=2, .value=0x0, .mask=0x4},
     }},
    {.nr = 302, .arch = AUDIT_ARCH_X86_64, .arg_count = 1,
     .arg_rules = {
        {.nr=302, .arch=AUDIT_ARCH_X86_64, .arg_idx=2, .value=0x0, .mask=0, .hi_zero=1},
     }},
    {.nr = 267, .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 334, .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 273, .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 218, .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 21,  .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 17,  .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 63,  .arch = AUDIT_ARCH_X86_64, .arg_count = 0}, /* uname: glibc startup on kernel 5.15 */
    {.nr = 89,  .arch = AUDIT_ARCH_X86_64, .arg_count = 0}, /* readlink: glibc startup on 5.15 */
    {.nr = 262, .arch = AUDIT_ARCH_X86_64, .arg_count = 0}, /* newfstatat: glibc stat on 5.15 */
    {.nr = 16,  .arch = AUDIT_ARCH_X86_64, .arg_count = 1,
     .arg_rules = {
        {.nr=16, .arch=AUDIT_ARCH_X86_64, .arg_idx=1, .value=0x5401, .mask=0},
     }},
    {.nr = 16,  .arch = AUDIT_ARCH_X86_64, .arg_count = 1,
     .arg_rules = {
        {.nr=16, .arch=AUDIT_ARCH_X86_64, .arg_idx=1, .value=0x802C542Au, .mask=0},
     }},
};
int axiom_whitelist_size = (int)(sizeof(axiom_whitelist)/sizeof(axiom_whitelist[0]));

seccomp_arg_rule axiom_arg_rules[] = {
    {.nr=9,   .arch=AUDIT_ARCH_X86_64, .arg_idx=3, .value=0x22, .mask=0},
    {.nr=9,   .arch=AUDIT_ARCH_X86_64, .arg_idx=2, .value=0x0,  .mask=0x4},
    {.nr=10,  .arch=AUDIT_ARCH_X86_64, .arg_idx=2, .value=0x0,  .mask=0x4},
    {.nr=302, .arch=AUDIT_ARCH_X86_64, .arg_idx=2, .value=0x0,  .mask=0, .hi_zero=1},
    {.nr=16,  .arch=AUDIT_ARCH_X86_64, .arg_idx=1, .value=0x5401, .mask=0},
    {.nr=16,  .arch=AUDIT_ARCH_X86_64, .arg_idx=1, .value=0x802C542A, .mask=0},
};
int axiom_arg_rules_size = (int)(sizeof(axiom_arg_rules)/sizeof(axiom_arg_rules[0]));

/* Dynamic profile ("dynamic-v1"): for dynamically linked targets whose
   loader (ld.so) must mmap ELF segments. Same syscall surface as the static
   profile plus informational calls (getpid/getuid family/uname/getcwd and
   stat/access variants current glibc uses). Two mmap alternatives, tried in
   order (first nr match wins; arg failure falls through to the next entry
   for the same nr, then to KILL):
     A anonymous: MAP_PRIVATE|MAP_ANONYMOUS set, PROT_EXEC clear (as static,
       but extra flag bits such as MAP_FIXED are tolerated);
     B file-backed: MAP_PRIVATE set, MAP_SHARED and MAP_ANONYMOUS clear,
       fd != -1, and never PROT_WRITE|PROT_EXEC together.
   mprotect keeps the no-PROT_EXEC rule, so executable memory can only ever
   come from a direct file mapping -- writable/anonymous memory can never
   become executable (W^X preserved). */
seccomp_rule axiom_whitelist_dynamic[] = {
    {.nr = 0,   .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 1,   .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 257, .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 3,   .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 8,   .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 12,  .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 9,   .arch = AUDIT_ARCH_X86_64, .arg_count = 3,
     .arg_rules = {
        {.nr=9, .arch=AUDIT_ARCH_X86_64, .arg_idx=3, .value=0x22, .mask=0x22},
        {.nr=9, .arch=AUDIT_ARCH_X86_64, .arg_idx=3, .value=0x0, .mask=0x1},
        {.nr=9, .arch=AUDIT_ARCH_X86_64, .arg_idx=2, .value=0x0, .mask=0x4},
     }},
    {.nr = 9,   .arch = AUDIT_ARCH_X86_64, .arg_count = 5,
     .arg_rules = {
        {.nr=9, .arch=AUDIT_ARCH_X86_64, .arg_idx=3, .value=0x2, .mask=0x2},
        {.nr=9, .arch=AUDIT_ARCH_X86_64, .arg_idx=3, .value=0x0, .mask=0x1},
        {.nr=9, .arch=AUDIT_ARCH_X86_64, .arg_idx=3, .value=0x0, .mask=0x20},
        {.nr=9, .arch=AUDIT_ARCH_X86_64, .arg_idx=4, .value=0xFFFFFFFFu, .mask=0, .invert=1},
        {.nr=9, .arch=AUDIT_ARCH_X86_64, .arg_idx=2, .value=0x6, .mask=0x6, .invert=1},
     }},
    {.nr = 11,  .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 59,  .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 231, .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 13,  .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 14,  .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 15,  .arch = AUDIT_ARCH_X86_64, .arg_count = 0}, /* rt_sigreturn: handler return */
    {.nr = 318, .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 228, .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 5,   .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 158, .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 10,  .arch = AUDIT_ARCH_X86_64, .arg_count = 1,
     .arg_rules = {
        {.nr=10, .arch=AUDIT_ARCH_X86_64, .arg_idx=2, .value=0x0, .mask=0x4},
     }},
    {.nr = 302, .arch = AUDIT_ARCH_X86_64, .arg_count = 1,
     .arg_rules = {
        {.nr=302, .arch=AUDIT_ARCH_X86_64, .arg_idx=2, .value=0x0, .mask=0, .hi_zero=1},
     }},
    {.nr = 267, .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 334, .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 273, .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 218, .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 21,  .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 17,  .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 39,  .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 63,  .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 89,  .arch = AUDIT_ARCH_X86_64, .arg_count = 0}, /* readlink: glibc startup on 5.15 */
    {.nr = 79,  .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 102, .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 104, .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 107, .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 108, .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 262, .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 269, .arch = AUDIT_ARCH_X86_64, .arg_count = 0},
    {.nr = 20,  .arch = AUDIT_ARCH_X86_64, .arg_count = 0}, /* writev: loader error paths */
    {.nr = 202, .arch = AUDIT_ARCH_X86_64, .arg_count = 0}, /* futex: libc/C++ guards */
    {.nr = 217, .arch = AUDIT_ARCH_X86_64, .arg_count = 0}, /* getdents64: readdir */
    {.nr = 436, .arch = AUDIT_ARCH_X86_64, .arg_count = 0}, /* close_range: closefrom */
    {.nr = 437, .arch = AUDIT_ARCH_X86_64, .arg_count = 0}, /* openat2: modern open paths */
    /* ioctl restricted to terminal queries glibc stdio issues for
       isatty(): TCGETS (0x5401) and TCGETS2 (0x802C542A) */
    {.nr = 16,  .arch = AUDIT_ARCH_X86_64, .arg_count = 1,
     .arg_rules = {
        {.nr=16, .arch=AUDIT_ARCH_X86_64, .arg_idx=1, .value=0x5401, .mask=0},
     }},
    {.nr = 16,  .arch = AUDIT_ARCH_X86_64, .arg_count = 1,
     .arg_rules = {
        {.nr=16, .arch=AUDIT_ARCH_X86_64, .arg_idx=1, .value=0x802C542Au, .mask=0},
     }},
};
int axiom_whitelist_dynamic_size = (int)(sizeof(axiom_whitelist_dynamic)/sizeof(axiom_whitelist_dynamic[0]));
int axiom_dynamic_arg_rules_size = 3 + 5 + 1 + 1 + 1 + 1;

#define ARCH_OFFSET   4
#define NR_OFFSET     0
#define ARG_OFFSET(i) (16 + (i) * 8)

static int count_instructions(const seccomp_rule *rules, int n)
{
    int count = 2, i, j;
    count += n * 2;
    count += 1;
    for (i = 0; i < n; i++) {
        if (rules[i].arg_count > 0) {
            for (j = 0; j < rules[i].arg_count; j++) {
                if (rules[i].arg_rules[j].mask != 0) count += 3;
                else count += 2;
                if (rules[i].arg_rules[j].hi_zero) count += 2;
            }
            count += 1;
        } else { count += 1; }
    }
    return count;
}

static int apply_rules(const seccomp_rule *rules, int n)
{
    struct sock_filter *filter;
    struct sock_fprog prog;
    int total, pos, i, j, *check_pos, kill_pos;

    total = count_instructions(rules, n);
    filter = calloc((size_t)total, sizeof(*filter));
    if (!filter) { axiom_log(LOG_ERROR,"seccomp: calloc\n"); return -1; }
    check_pos = calloc((size_t)n, sizeof(int));
    if (!check_pos) { free(filter); return -1; }

    pos = 0;
    filter[pos++] = BPF_STMT(BPF_LD|BPF_W|BPF_ABS, ARCH_OFFSET);
    filter[pos++] = BPF_JUMP(BPF_JMP|BPF_JEQ, AUDIT_ARCH_X86_64, 0, 0);

    for (i = 0; i < n; i++) {
        filter[pos++] = BPF_STMT(BPF_LD|BPF_W|BPF_ABS, NR_OFFSET);
        filter[pos++] = BPF_JUMP(BPF_JMP|BPF_JEQ, (uint32_t)rules[i].nr, 0, 0);
    }

    for (i = 0; i < n; i++) {
        check_pos[i] = pos;
        if (rules[i].arg_count > 0) {
            for (j = 0; j < rules[i].arg_count; j++) {
                const seccomp_arg_rule *r = &rules[i].arg_rules[j];
                int off = ARG_OFFSET(r->arg_idx);
                /* classic BPF has no JNE: inverted rules keep JEQ and the
                   patch step swaps the fail branch from jf to jt. */
                unsigned int jmp = BPF_JMP | BPF_JEQ;
                if (r->mask != 0) {
                    filter[pos++] = BPF_STMT(BPF_LD|BPF_W|BPF_ABS, off);
                    filter[pos++] = BPF_STMT(BPF_ALU|BPF_AND, r->mask);
                    filter[pos++] = BPF_JUMP(jmp, r->value, 0, 1);
                } else {
                    filter[pos++] = BPF_STMT(BPF_LD|BPF_W|BPF_ABS, off);
                    filter[pos++] = BPF_JUMP(jmp, r->value, 0, 1);
                }
                if (r->hi_zero) {
                    filter[pos++] = BPF_STMT(BPF_LD|BPF_W|BPF_ABS, off + 4);
                    filter[pos++] = BPF_JUMP(BPF_JMP|BPF_JEQ, 0, 0, 1);
                }
            }
            filter[pos++] = BPF_STMT(BPF_RET, SECCOMP_RET_ALLOW);
        } else {
            filter[pos++] = BPF_STMT(BPF_RET, SECCOMP_RET_ALLOW);
        }
    }

    kill_pos = pos;
    filter[pos++] = BPF_STMT(BPF_RET, SECCOMP_RET_KILL);

    filter[1].jt = 0;
    {
        int off = kill_pos - 2;
        if (off < 0 || off > 255) {
            axiom_log(LOG_ERROR,"seccomp: filter too large, jump offset %d exceeds BPF 8-bit limit\n", off);
            free(filter); free(check_pos); return -1;
        }
        filter[1].jf = (uint8_t)off;
    }

    for (i = 0; i < n; i++) {
        int nr_idx = 2 + i*2 + 1;
        int jt = check_pos[i] - (nr_idx + 1);
        int jf;
        if (i < n - 1)
            jf = 1;
        else
            jf = kill_pos - (nr_idx + 1);
        if (jt < 0 || jt > 255 || jf < 0 || jf > 255) {
            axiom_log(LOG_ERROR,"seccomp: filter too large, jump offset (jt=%d jf=%d) exceeds BPF 8-bit limit\n", jt, jf);
            free(filter); free(check_pos); return -1;
        }
        filter[nr_idx].jt = (uint8_t)jt;
        filter[nr_idx].jf = (uint8_t)jf;
    }

    pos = 2 + n * 2;
    for (i = 0; i < n; i++) {
        /* Failure of an arg check falls through to the next entry for the
           same syscall nr when one exists (alternative rules, e.g. dynamic
           mmap), and to KILL only after the last alternative. */
        int fail_target = (i + 1 < n && rules[i + 1].nr == rules[i].nr)
                          ? check_pos[i + 1] : kill_pos;
        pos = check_pos[i];
        if (rules[i].arg_count > 0) {
            for (j = 0; j < rules[i].arg_count; j++) {
                const seccomp_arg_rule *r = &rules[i].arg_rules[j];
                int off;
                if (r->mask != 0)
                    pos += 2;
                else
                    pos += 1;
                off = fail_target - pos - 1;
                if (off < 0 || off > 255) {
                    axiom_log(LOG_ERROR,"seccomp: filter too large, arg jump offset %d exceeds BPF 8-bit limit\n", off);
                    free(filter); free(check_pos); return -1;
                }
                if (r->invert) {
                    filter[pos].jt = (uint8_t)off;
                    filter[pos].jf = 0;
                } else {
                    filter[pos].jf = (uint8_t)off;
                }
                pos++;
                if (r->hi_zero) {
                    /* extra LD sits at pos, its JEQ at pos+1 */
                    off = fail_target - (pos + 1) - 1;
                    if (off < 0 || off > 255) {
                        axiom_log(LOG_ERROR,"seccomp: filter too large, hi-word jump offset %d exceeds BPF 8-bit limit\n", off);
                        free(filter); free(check_pos); return -1;
                    }
                    filter[pos + 1].jf = (uint8_t)off;
                    pos += 2;
                }
            }
            pos++;
        } else {
            pos++;
        }
    }

    prog.len = (unsigned short)total;
    prog.filter = filter;

    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog, 0, 0) < 0) {
        axiom_log(LOG_ERROR,"seccomp: PR_SET_SECCOMP: %s\n",strerror(errno));
        free(filter); free(check_pos); return -1;
    }
    free(filter);
    free(check_pos);
    return 0;
}

int apply_whitelist_profile(int dynamic)
{
    if (dynamic)
        return apply_rules(axiom_whitelist_dynamic, axiom_whitelist_dynamic_size);
    return apply_rules(axiom_whitelist, axiom_whitelist_size);
}

int apply_whitelist(void)
{
    return apply_whitelist_profile(0);
}

#ifdef ZJAIL_GENERATED_PROFILE
int apply_generated_profile(void)
{
    return apply_rules(gen_profile, gen_profile_size);
}
#endif

/* Minimal guard used when seccomp is not enforced: allow everything
   except prctl(PR_SET_PDEATHSIG, ...), so a guest cannot disarm the
   parent-death protection armed by the child before exec. Kills with
   SIGSYS on a SET_PDEATHSIG attempt. The x32 ABI shares this audit arch
   and sets bit 30 in the syscall number (x32 prctl = 0x4000009d), so the
   number is masked before the compare; without it the guard would be
   bypassable on kernels built with CONFIG_X86_X32_ABI. */
int apply_pdeath_guard(void)
{
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS, 4),                    /* arch */
        BPF_JUMP(BPF_JMP|BPF_JEQ, AUDIT_ARCH_X86_64, 0, 5),   /* -> KILL */
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS, 0),                    /* nr */
        BPF_STMT(BPF_ALU|BPF_AND, ~0x40000000U),              /* strip the x32 bit */
        BPF_JUMP(BPF_JMP|BPF_JEQ, 157, 0, 3),                 /* prctl? -> arg check, else ALLOW */
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS, 16),                   /* arg0 (option) */
        BPF_JUMP(BPF_JMP|BPF_JEQ, 1, 0, 1),                   /* PR_SET_PDEATHSIG -> KILL, else ALLOW */
        BPF_STMT(BPF_RET, SECCOMP_RET_KILL),
        BPF_STMT(BPF_RET, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog;
    prog.len = (unsigned short)(sizeof(f)/sizeof(f[0]));
    prog.filter = f;
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog, 0, 0) < 0) {
        axiom_log(LOG_ERROR,"seccomp: PDEATHSIG guard install failed: %s\n",strerror(errno));
        return -1;
    }
    return 0;
}

AXIOM_STATIC_ASSERT(sizeof(struct sock_filter) == 8, sock_filter_size);

