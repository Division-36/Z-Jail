/* End-to-end structural test for a generated profile: the table emitted
 * by tools/seccomp-profile-generator (from tools/example.policy) is fed
 * through the real emitter (src/seccomp_bpf.c) with prctl intercepted
 * via --wrap, the same technique as seccomp_emitter_test.c. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../include/z_jail.h"
#include "../include/seccomp_bpf.h"

static int n_pass, n_fail;
static void check(const char *name, int cond)
{
    if (cond) { n_pass++; printf("  %-46s PASS\n", name); }
    else { n_fail++; printf("  %-46s FAIL\n", name); }
}

static struct sock_filter *g_copy;
static unsigned short g_len;

int __wrap_prctl(int option, unsigned long a2, unsigned long a3,
                 unsigned long a4, unsigned long a5)
{
    (void)a4; (void)a5;
    if (option == PR_SET_SECCOMP && a2 == SECCOMP_MODE_FILTER) {
        struct sock_fprog *p = (struct sock_fprog *)(void *)a3;
        free(g_copy);
        g_copy = malloc(sizeof(*g_copy) * p->len);
        if (g_copy)
            memcpy(g_copy, p->filter, sizeof(*g_copy) * p->len);
        g_len = p->len;
    }
    return 0;
}

static const seccomp_rule *find_nr(int nr)
{
    int i;
    for (i = 0; i < gen_profile_size; i++)
        if (gen_profile[i].nr == nr)
            return &gen_profile[i];
    return NULL;
}

int main(void)
{
    int rc, i, max_off = 0, allows = 0, arg_sum = 0;
    const seccomp_rule *mmap_rule, *prlimit_rule;

    printf("=== Generated Profile Test (tools/example.policy) ===\n");
    check("gen profile non-empty", gen_profile_size > 0);
    for (i = 0; i < gen_profile_size; i++)
        arg_sum += gen_profile[i].arg_count;
    check("gen arg rules size matches entries", arg_sum == gen_arg_rules_size);
    check("gen arg rules present", gen_arg_rules_size > 0);

    mmap_rule = find_nr(9);
    check("mmap entry present", mmap_rule != NULL);
    if (mmap_rule != NULL) {
        check("mmap arg rules: flags eq 0x22",
              mmap_rule->arg_count == 2 &&
              mmap_rule->arg_rules[0].arg_idx == 3 &&
              mmap_rule->arg_rules[0].value == 0x22 &&
              mmap_rule->arg_rules[0].mask == 0);
        check("mmap arg rules: prot PROT_EXEC masked out",
              mmap_rule->arg_rules[1].arg_idx == 2 &&
              mmap_rule->arg_rules[1].mask == 0x4 &&
              mmap_rule->arg_rules[1].value == 0);
    }
    prlimit_rule = find_nr(302);
    check("prlimit64 entry present", prlimit_rule != NULL);
    if (prlimit_rule != NULL)
        check("prlimit64 hi_zero arg rule",
              prlimit_rule->arg_count == 1 &&
              prlimit_rule->arg_rules[0].hi_zero == 1);

    axiom_log_level = LOG_NONE;
    rc = apply_generated_profile();
    check("generated emitter returns 0", rc == 0 && g_copy != NULL);
    if (g_copy != NULL) {
        for (i = 0; i < (int)g_len; i++) {
            if (g_copy[i].jt > max_off) max_off = g_copy[i].jt;
            if (g_copy[i].jf > max_off) max_off = g_copy[i].jf;
            if (g_copy[i].code == (BPF_RET|BPF_K) &&
                g_copy[i].k == SECCOMP_RET_ALLOW)
                allows++;
        }
        printf("  [generated: len=%u max_jump=%d allows=%d entries=%d]\n",
               g_len, max_off, allows, gen_profile_size);
        check("generated max jump offset <= 255", max_off <= 255);
        check("generated len within kernel limit", g_len > 0 && g_len <= 4096);
        check("generated ALLOW count == entries", allows == gen_profile_size);
        check("generated ends with RET KILL",
              g_copy[g_len-1].code == (BPF_RET|BPF_K) &&
              g_copy[g_len-1].k == SECCOMP_RET_KILL);
        check("generated starts with arch check",
              g_copy[0].code == (BPF_LD|BPF_W|BPF_ABS) && g_copy[0].k == 4 &&
              g_copy[1].code == (BPF_JMP|BPF_JEQ) &&
              g_copy[1].k == AUDIT_ARCH_X86_64);
    }
    printf("--- %d passed, %d failed ---\n", n_pass, n_fail);
    free(g_copy);
    return n_fail > 0 ? 1 : 0;
}
