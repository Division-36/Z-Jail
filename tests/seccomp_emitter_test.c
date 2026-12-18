/* Structural tests for the generated seccomp BPF programs using the real
   emitter (src/seccomp_bpf.c) with prctl intercepted via --wrap, the same
   technique as _benchmarks/seccomp_robustness/measure.c. The filter buffer
   is copied inside the wrapper because apply_rules frees it after install. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../include/z_jail.h"
#include "../include/seccomp_bpf.h"

static int n_pass, n_fail;
static void check(const char *name, int cond){
	if(cond){ n_pass++; printf("  %-44s PASS\n", name); }
	else { n_fail++; printf("  %-44s FAIL\n", name); }
}

static struct sock_filter *g_copy;
static unsigned short g_len;

int __wrap_prctl(int option, unsigned long a2, unsigned long a3,
	unsigned long a4, unsigned long a5){
	(void)a4; (void)a5;
	if(option == PR_SET_SECCOMP && a2 == SECCOMP_MODE_FILTER){
		struct sock_fprog *p = (struct sock_fprog *)(void *)a3;
		free(g_copy);
		g_copy = malloc(sizeof(*g_copy) * p->len);
		if(g_copy) memcpy(g_copy, p->filter, sizeof(*g_copy) * p->len);
		g_len = p->len;
	}
	return 0;
}

static void metrics(int dynamic, int expect_entries, int expect_len){
	int max_off = 0, allows = 0, i, rc;
	char name[128];
	axiom_log_level = LOG_NONE;
	rc = apply_whitelist_profile(dynamic);
	snprintf(name, sizeof(name), "profile %d emitter returns 0", dynamic);
	check(name, rc == 0 && g_copy != NULL);
	if(!g_copy) return;
	for(i = 0; i < (int)g_len; i++){
		if(g_copy[i].jt > max_off) max_off = g_copy[i].jt;
		if(g_copy[i].jf > max_off) max_off = g_copy[i].jf;
		if(g_copy[i].code == (BPF_RET|BPF_K) && g_copy[i].k == SECCOMP_RET_ALLOW) allows++;
	}
	printf("  [profile %d: len=%u max_jump=%d allows=%d]\n", dynamic, g_len, max_off, allows);
	snprintf(name, sizeof(name), "profile %d max jump offset <= 255", dynamic);
	check(name, max_off <= 255);
	snprintf(name, sizeof(name), "profile %d ALLOW count == entries", dynamic);
	check(name, allows == expect_entries);
	if(expect_len > 0){
		snprintf(name, sizeof(name), "profile %d instruction count exact", dynamic);
		check(name, (int)g_len == expect_len);
	}
	snprintf(name, sizeof(name), "profile %d ends with RET KILL", dynamic);
	check(name, g_copy[g_len-1].code == (BPF_RET|BPF_K) && g_copy[g_len-1].k == SECCOMP_RET_KILL);
	snprintf(name, sizeof(name), "profile %d starts with arch check", dynamic);
	check(name, g_copy[0].code == (BPF_LD|BPF_W|BPF_ABS) && g_copy[0].k == 4
		&& g_copy[1].code == (BPF_JMP|BPF_JEQ) && g_copy[1].k == AUDIT_ARCH_X86_64);
}

int main(void){
	printf("=== Seccomp Emitter Test ===\n");
	check("static size == 30", axiom_whitelist_size == 30);
	check("static arg rules == 6", axiom_arg_rules_size == 6);
	metrics(0, 30, 109);
	check("dynamic size == 43", axiom_whitelist_dynamic_size == 43);
	check("dynamic arg rules == 12", axiom_dynamic_arg_rules_size == 12);
	metrics(1, 43, 166);
	{int rc = apply_pdeath_guard();
	 check("pdeath guard install returns 0, 9 insns", rc == 0 && g_copy != NULL && g_len == 9);
	 if(g_copy && g_len == 9){
		 check("pdeath guard: arch check first", g_copy[0].code == (BPF_LD|BPF_W|BPF_ABS) && g_copy[0].k == 4);
		 check("pdeath guard: x32 bit stripped", g_copy[3].code == (BPF_ALU|BPF_AND) && g_copy[3].k == ~0x40000000U);
		 check("pdeath guard: prctl nr 157 targeted", g_copy[4].code == (BPF_JMP|BPF_JEQ) && g_copy[4].k == 157);
		 check("pdeath guard: option 1 targeted", g_copy[6].code == (BPF_JMP|BPF_JEQ) && g_copy[6].k == 1);
		 check("pdeath guard: KILL then ALLOW", g_copy[7].k == SECCOMP_RET_KILL && g_copy[8].k == SECCOMP_RET_ALLOW);
	 }}
	printf("--- %d passed, %d failed ---\n", n_pass, n_fail);
	free(g_copy);
	return n_fail > 0 ? 1 : 0;
}
