/*
 * seccomp-profile-generator -- declarative seccomp policy compiler.
 *
 * Input:  a small line-based policy (see tools/README.md):
 *           arch x86_64
 *           default kill | errno <n>
 *           preset enosys
 *           group <name>...
 *           allow <syscall> [argN <op> <value>...]
 *           deny <syscall>...
 *         ops: eq | ne | mask <mask> <value> | eq64
 * Output: OCI-format JSON profile and/or a C table for src/seccomp_bpf.c's
 *         emitter. Deny-by-default, deny wins over allow, unknown names or
 *         architectures are hard errors (never silent drops). ADR 005.
 */
#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { const char *name; int nr; } sc_entry;
static const sc_entry sc_table[] = {
#include "syscalls_x86_64.inc"
};
#define SC_COUNT (sizeof(sc_table) / sizeof(sc_table[0]))

#define MAX_GROUP_MEMBERS 32
#define MAX_ALTS 8
#define MAX_CONDS 6 /* matches seccomp_rule.arg_rules[6] */
#define MAX_LINE 1024
#define INSNS_LIMIT 4096

enum { OP_EQ, OP_NE, OP_MASK, OP_EQ64 };
enum { ACT_ALLOW, ACT_ENOSYS };
enum { DEF_KILL, DEF_ERRNO };

typedef struct {
    int arg;
    int op;
    uint32_t v1; /* value (eq/ne/eq64) or mask (mask) */
    uint32_t v2; /* expected value (mask only) */
} cond_t;

typedef struct {
    cond_t conds[MAX_CONDS];
    int nconds;
} alt_t;

typedef struct {
    int plain_allow; /* group membership or a bare `allow name` */
    int denied;
    int has_conds;
    alt_t alts[MAX_ALTS];
    int nalts;
} sc_state;

static sc_state g_states[SC_COUNT];
static const sc_entry *g_by_nr[SC_COUNT];
static int g_arch_set;
static int g_default_kind = DEF_KILL;
static int g_default_errno;
static int g_preset_enosys;

/* Named syscall groups (systemd-inspired, curated small). */
static const char *const grp_basic_io[] = {
    "read", "write", "close", "lseek", "pread64", "pwrite64", "readv",
    "writev", "dup", "dup2", "dup3", "close_range", NULL
};
static const char *const grp_file_system[] = {
    "openat", "access", "fstat", "newfstatat", "readlink", "readlinkat",
    "getdents64", "unlink", "unlinkat", NULL
};
static const char *const grp_process[] = {
    "execve", "exit", "exit_group", "clone", "fork", "vfork", "wait4",
    "getpid", "gettid", NULL
};
static const char *const grp_memory[] = {
    "brk", "mmap", "munmap", "mprotect", "madvise", NULL
};
static const char *const grp_signal[] = {
    "rt_sigaction", "rt_sigprocmask", "rt_sigreturn", "kill", "sigaltstack",
    NULL
};
static const char *const grp_time[] = {
    "clock_gettime", "gettimeofday", "time", "nanosleep",
    "clock_nanosleep", NULL
};
static const char *const grp_ipc[] = {
    "pipe", "pipe2", "futex", NULL
};
static const char *const grp_network[] = {
    "socket", "connect", "bind", "listen", "accept", "accept4", "sendto",
    "recvfrom", "sendmsg", "recvmsg", "setsockopt", "getsockopt",
    "shutdown", NULL
};

typedef struct { const char *name; const char *const *members; } group_t;
static const group_t g_groups[] = {
    { "basic-io", grp_basic_io },
    { "file-system", grp_file_system },
    { "process", grp_process },
    { "memory", grp_memory },
    { "signal", grp_signal },
    { "time", grp_time },
    { "ipc", grp_ipc },
    { "network", grp_network },
};

static const char *const g_enosys_preset[] = { "clone3", "faccessat2", NULL };

static const char *g_policy;
static int g_lineno;

static int fail(const char *what, const char *detail)
{
    fprintf(stderr, "%s:%d: %s: %s\n", g_policy, g_lineno, what, detail);
    return -1;
}

static int lookup(const char *name)
{
    size_t i;
    for (i = 0; i < SC_COUNT; i++)
        if (strcmp(sc_table[i].name, name) == 0)
            return (int)i;
    return -1;
}

static int parse_u32(const char *s, uint32_t *out)
{
    char *end = NULL;
    unsigned long long v;
    errno = 0;
    v = strtoull(s, &end, 0);
    if (errno != 0 || end == s || *end != '\0' || v > 0xffffffffULL)
        return -1;
    *out = (uint32_t)v;
    return 0;
}

static int is_preset_name(const char *name)
{
    int i;
    for (i = 0; g_enosys_preset[i] != NULL; i++)
        if (strcmp(g_enosys_preset[i], name) == 0)
            return 1;
    return 0;
}

static int group_allow(const char *gname)
{
    size_t gi;
    for (gi = 0; gi < sizeof(g_groups) / sizeof(g_groups[0]); gi++) {
        const group_t *g = &g_groups[gi];
        int i;
        if (strcmp(g->name, gname) != 0)
            continue;
        for (i = 0; g->members[i] != NULL; i++) {
            int idx = lookup(g->members[i]);
            if (idx < 0)
                return fail("unknown syscall in group", g->members[i]);
            g_states[idx].plain_allow = 1;
        }
        return 0;
    }
    return fail("unknown group", gname);
}

/* Parse the condition triples after an `allow <name>`; ntok tokens remain. */
static int parse_conds(int idx, char **tok, int ntok)
{
    sc_state *st = &g_states[idx];
    alt_t *alt;
    int i = 0;

    if (st->nalts >= MAX_ALTS)
        return fail("too many alternatives for syscall", sc_table[idx].name);
    alt = &st->alts[st->nalts];
    alt->nconds = 0;
    while (i < ntok) {
        cond_t *c;
        const char *argtok = tok[i++];
        long argno;
        if (strncmp(argtok, "arg", 3) != 0 || !isdigit((unsigned char)argtok[3]))
            return fail("expected argN condition", argtok);
        argno = strtol(argtok + 3, NULL, 10);
        if (argno < 0 || argno > 5)
            return fail("arg index out of range 0..5", argtok);
        if (alt->nconds >= MAX_CONDS)
            return fail("too many conditions", sc_table[idx].name);
        if (i >= ntok)
            return fail("missing operator", argtok);
        c = &alt->conds[alt->nconds];
        c->arg = (int)argno;
        c->v2 = 0;
        if (strcmp(tok[i], "eq") == 0) {
            c->op = OP_EQ;
            if (++i >= ntok || parse_u32(tok[i++], &c->v1) != 0)
                return fail("bad value for eq", argtok);
        } else if (strcmp(tok[i], "ne") == 0) {
            c->op = OP_NE;
            if (++i >= ntok || parse_u32(tok[i++], &c->v1) != 0)
                return fail("bad value for ne", argtok);
        } else if (strcmp(tok[i], "eq64") == 0) {
            c->op = OP_EQ64;
            if (++i >= ntok || parse_u32(tok[i++], &c->v1) != 0)
                return fail("bad value for eq64", argtok);
        } else if (strcmp(tok[i], "mask") == 0) {
            c->op = OP_MASK;
            if (++i >= ntok || parse_u32(tok[i++], &c->v1) != 0)
                return fail("bad mask value", argtok);
            if (i >= ntok || parse_u32(tok[i++], &c->v2) != 0)
                return fail("bad masked value", argtok);
        } else {
            return fail("unsupported operator (eq|ne|mask|eq64)", tok[i]);
        }
        alt->nconds++;
    }
    st->nalts++;
    st->has_conds = 1;
    return 0;
}

static int parse_policy(const char *path)
{
    FILE *fp = fopen(path, "r");
    char line[MAX_LINE];
    char *save = NULL;
    int lineno = 0;

    if (fp == NULL) {
        fprintf(stderr, "%s: %s\n", path, strerror(errno));
        return -1;
    }
    g_policy = path;
    while (fgets(line, sizeof(line), fp) != NULL) {
        char *tok[64];
        int ntok = 0;
        char *t;

        lineno++;
        g_lineno = lineno;
        char *hash = strchr(line, '#');
        if (hash != NULL)
            *hash = '\0';
        for (t = strtok_r(line, " \t\r\n", &save); t != NULL;
             t = strtok_r(NULL, " \t\r\n", &save)) {
            if (ntok >= (int)(sizeof(tok) / sizeof(tok[0]))) {
                fclose(fp);
                return fail("too many tokens", "line");
            }
            tok[ntok++] = t;
        }
        if (ntok == 0)
            continue;

        if (strcmp(tok[0], "arch") == 0) {
            if (ntok != 2 || strcmp(tok[1], "x86_64") != 0) {
                fclose(fp);
                return fail("unsupported arch (v1: x86_64)", ntok > 1 ? tok[1] : "?");
            }
            if (g_arch_set) {
                fclose(fp);
                return fail("duplicate arch directive", tok[1]);
            }
            g_arch_set = 1;
        } else if (strcmp(tok[0], "default") == 0) {
            if (ntok >= 2 && strcmp(tok[1], "kill") == 0 && ntok == 2) {
                g_default_kind = DEF_KILL;
            } else if (ntok == 3 && strcmp(tok[1], "errno") == 0) {
                uint32_t n;
                if (parse_u32(tok[2], &n) != 0 || n > 0xffff) {
                    fclose(fp);
                    return fail("bad default errno", tok[2]);
                }
                g_default_kind = DEF_ERRNO;
                g_default_errno = (int)n;
            } else if (ntok == 2 && strcmp(tok[1], "allow") == 0) {
                fclose(fp);
                return fail("default allow is not supported in v1 "
                            "(deny-subtract mode is phase 2)", tok[1]);
            } else {
                fclose(fp);
                return fail("usage: default kill | default errno <n>", tok[0]);
            }
        } else if (strcmp(tok[0], "preset") == 0) {
            if (ntok != 2 || strcmp(tok[1], "enosys") != 0) {
                fclose(fp);
                return fail("unknown preset (v1: enosys)", ntok > 1 ? tok[1] : "?");
            }
            g_preset_enosys = 1;
        } else if (strcmp(tok[0], "group") == 0) {
            int i;
            if (ntok < 2) {
                fclose(fp);
                return fail("group needs at least one name", tok[0]);
            }
            for (i = 1; i < ntok; i++)
                if (group_allow(tok[i]) != 0) {
                    fclose(fp);
                    return -1;
                }
        } else if (strcmp(tok[0], "allow") == 0) {
            int i, first_cond = ntok;

            if (ntok < 2) {
                fclose(fp);
                return fail("allow needs a syscall name", tok[0]);
            }
            /* Names until the first argN token; conditions (if any)
             * belong to the single preceding name. */
            for (i = 1; i < ntok; i++) {
                if (strncmp(tok[i], "arg", 3) == 0 &&
                    isdigit((unsigned char)tok[i][3])) {
                    first_cond = i;
                    break;
                }
            }
            if (first_cond < ntok && first_cond - 1 > 1) {
                fclose(fp);
                return fail("argument conditions apply to one syscall; "
                            "split the line", tok[1]);
            }
            for (i = 1; i < first_cond; i++) {
                int idx = lookup(tok[i]);
                if (idx < 0) {
                    fclose(fp);
                    return fail("unknown syscall", tok[i]);
                }
                if (i == first_cond - 1 && first_cond < ntok) {
                    if (parse_conds(idx, tok + first_cond,
                                    ntok - first_cond) != 0) {
                        fclose(fp);
                        return -1;
                    }
                } else {
                    g_states[idx].plain_allow = 1;
                }
            }
        } else if (strcmp(tok[0], "deny") == 0) {
            int i;
            if (ntok < 2) {
                fclose(fp);
                return fail("deny needs at least one name", tok[0]);
            }
            for (i = 1; i < ntok; i++) {
                int idx;
                if (strncmp(tok[i], "arg", 3) == 0) {
                    fclose(fp);
                    return fail("conditions on deny are not supported", tok[i]);
                }
                idx = lookup(tok[i]);
                if (idx < 0) {
                    fclose(fp);
                    return fail("unknown syscall", tok[i]);
                }
                g_states[idx].denied = 1;
            }
        } else {
            fclose(fp);
            return fail("unknown directive", tok[0]);
        }
    }
    fclose(fp);
    g_lineno = lineno;
    if (!g_arch_set)
        return fail("missing arch directive", "add: arch x86_64");
    return 0;
}

/* Effective action for a table entry after deny/preset resolution. */
static int effective_action(int idx)
{
    const sc_state *st = &g_states[idx];
    if (st->denied)
        return -1;
    if (g_preset_enosys && is_preset_name(sc_table[idx].name))
        return ACT_ENOSYS;
    if (st->plain_allow || st->has_conds)
        return ACT_ALLOW;
    return -1;
}

static int by_nr_cmp(const void *a, const void *b)
{
    const sc_entry *ea = *(const sc_entry *const *)a;
    const sc_entry *eb = *(const sc_entry *const *)b;
    return (ea->nr > eb->nr) - (ea->nr < eb->nr);
}

static long estimate_insns(void)
{
    long total = 4; /* arch check + framing + terminal ALLOW/KILL */
    size_t i;
    for (i = 0; i < SC_COUNT; i++) {
        const sc_state *st = &g_states[i];
        int a, k;
        if (effective_action((int)i) != ACT_ALLOW)
            continue;
        if (st->has_conds) {
            for (a = 0; a < st->nalts; a++) {
                total += 2 + 1; /* nr check + return */
                for (k = 0; k < st->alts[a].nconds; k++) {
                    const cond_t *c = &st->alts[a].conds[k];
                    total += (c->op == OP_MASK) ? 3 : 2;
                    if (c->op == OP_EQ64)
                        total += 2;
                }
            }
            if (st->plain_allow)
                total += 3; /* unconditional fall-through */
        } else {
            total += 3;
        }
    }
    return total;
}

static void warn_overlaps(void)
{
    size_t i;
    for (i = 0; i < SC_COUNT; i++) {
        const sc_state *st = &g_states[i];
        if (st->denied && (st->plain_allow || st->has_conds))
            fprintf(stderr, "warning: %s is both allowed and denied; "
                            "deny wins\n", sc_table[i].name);
        if (st->plain_allow && st->has_conds)
            fprintf(stderr, "warning: %s has both an unconditional allow "
                            "and argument rules; the rules are shadowed\n",
                    sc_table[i].name);
    }
}

static void json_cond(FILE *fp, const cond_t *c)
{
    switch (c->op) {
    case OP_EQ:
    case OP_EQ64:
        fprintf(fp, "{\"index\": %d, \"value\": %" PRIu32
                    ", \"op\": \"SCMP_CMP_EQ\"}", c->arg, c->v1);
        break;
    case OP_NE:
        fprintf(fp, "{\"index\": %d, \"value\": %" PRIu32
                    ", \"op\": \"SCMP_CMP_NE\"}", c->arg, c->v1);
        break;
    case OP_MASK:
        /* OCI/libseccomp datum_a is the mask: (arg & value) == valueTwo. */
        fprintf(fp, "{\"index\": %d, \"value\": %" PRIu32
                    ", \"valueTwo\": %" PRIu32
                    ", \"op\": \"SCMP_CMP_MASKED_EQ\"}",
                c->arg, c->v1, c->v2);
        break;
    }
}

static int emit_json(FILE *fp)
{
    size_t i;
    int first = 1;

    fprintf(fp, "{\n  \"defaultAction\": \"%s\"",
            g_default_kind == DEF_KILL ? "SCMP_ACT_KILL_PROCESS"
                                       : "SCMP_ACT_ERRNO");
    if (g_default_kind == DEF_ERRNO)
        fprintf(fp, ",\n  \"defaultErrnoRet\": %d", g_default_errno);
    fprintf(fp, ",\n  \"architectures\": [\"SCMP_ARCH_X86_64\"],\n"
                "  \"syscalls\": [\n");

    /* Plain unconditional allows, grouped, in nr order. */
    fprintf(fp, "    {\"names\": [");
    for (i = 0; i < SC_COUNT; i++) {
        int idx = (int)(g_by_nr[i] - sc_table);
        const sc_state *st = &g_states[idx];
        if (effective_action(idx) == ACT_ALLOW && !st->has_conds) {
            fprintf(fp, "%s\"%s\"", first ? "" : ", ", sc_table[idx].name);
            first = 0;
        }
    }
    fprintf(fp, "], \"action\": \"SCMP_ACT_ALLOW\"}");

    /* ENOSYS preset names. */
    if (g_preset_enosys) {
        int any = 0;
        fprintf(fp, ",\n    {\"names\": [");
        for (i = 0; i < SC_COUNT; i++) {
            int idx = (int)(g_by_nr[i] - sc_table);
            if (effective_action(idx) == ACT_ENOSYS) {
                fprintf(fp, "%s\"%s\"", any ? ", " : "", sc_table[idx].name);
                any = 1;
            }
        }
        fprintf(fp, "], \"action\": \"SCMP_ACT_ERRNO\", \"errnoRet\": 38}");
    }

    /* Argument-ruled alternatives, one entry each. */
    for (i = 0; i < SC_COUNT; i++) {
        int idx = (int)(g_by_nr[i] - sc_table);
        const sc_state *st = &g_states[idx];
        int a, k;
        if (effective_action(idx) != ACT_ALLOW || !st->has_conds)
            continue;
        for (a = 0; a < st->nalts; a++) {
            fprintf(fp, ",\n    {\"names\": [\"%s\"], "
                        "\"action\": \"SCMP_ACT_ALLOW\", \"args\": [",
                    sc_table[idx].name);
            for (k = 0; k < st->alts[a].nconds; k++) {
                fprintf(fp, "%s", k ? ", " : "");
                json_cond(fp, &st->alts[a].conds[k]);
            }
            fprintf(fp, "]}");
        }
        if (st->plain_allow)
            fprintf(fp, ",\n    {\"names\": [\"%s\"], "
                        "\"action\": \"SCMP_ACT_ALLOW\"}",
                    sc_table[idx].name);
    }
    fprintf(fp, "\n  ]\n}\n");
    return ferror(fp) ? -1 : 0;
}

static void c_cond(FILE *fp, int nr, const cond_t *c)
{
    uint32_t mask = 0, value = c->v1;
    int invert = 0, hi_zero = 0;
    if (c->op == OP_NE)
        invert = 1;
    if (c->op == OP_MASK) {
        mask = c->v1;
        value = c->v2;
    }
    if (c->op == OP_EQ64)
        hi_zero = 1;
    fprintf(fp, "{ .nr = %d, .arch = AUDIT_ARCH_X86_64, .arg_idx = %d, "
                ".value = 0x%x, .mask = 0x%x, .hi_zero = %d, .invert = %d }",
            nr, c->arg, value, mask, hi_zero, invert);
}

static int emit_c(FILE *fp, const char *srcname)
{
    size_t i;
    long entries = 0, argrules = 0;

    /* The C emitter is allow-or-kill: ENOSYS cannot be expressed. */
    if (g_preset_enosys) {
        for (i = 0; i < SC_COUNT; i++)
            if (effective_action((int)i) == ACT_ENOSYS) {
                fprintf(stderr, "error: preset %s would be ENOSYS but the "
                                "C emitter only allows or kills; "
                                "use JSON output or drop the preset\n",
                        sc_table[i].name);
                return -1;
            }
    }
    fprintf(fp, "/* generated by seccomp-profile-generator from %s;\n"
                " * do not edit by hand. Expects <linux/audit.h> and\n"
                " * include/seccomp_bpf.h to be included first. */\n",
            srcname);
    fprintf(fp, "static const seccomp_rule gen_profile[] = {\n");
    for (i = 0; i < SC_COUNT; i++) {
        int idx = (int)(g_by_nr[i] - sc_table);
        const sc_state *st = &g_states[idx];
        int nr = sc_table[idx].nr;
        int a, k;
        if (effective_action(idx) != ACT_ALLOW)
            continue;
        if (st->has_conds) {
            for (a = 0; a < st->nalts; a++) {
                fprintf(fp, "    { .nr = %d, .arch = AUDIT_ARCH_X86_64, "
                            ".arg_count = %d, .arg_rules = { ",
                        nr, st->alts[a].nconds);
                for (k = 0; k < st->alts[a].nconds; k++) {
                    fprintf(fp, "%s", k ? ", " : "");
                    c_cond(fp, nr, &st->alts[a].conds[k]);
                    argrules++;
                }
                fprintf(fp, " } },\n");
                entries++;
            }
            if (!st->plain_allow)
                continue;
        }
        fprintf(fp, "    { .nr = %d, .arch = AUDIT_ARCH_X86_64, "
                    ".arg_count = 0 },\n", nr);
        entries++;
    }
    fprintf(fp, "};\n");
    fprintf(fp, "static const int gen_profile_size = %ld;\n", entries);
    fprintf(fp, "static const int gen_arg_rules_size = %ld;\n", argrules);
    return ferror(fp) ? -1 : 0;
}

static void usage(const char *argv0)
{
    fprintf(stderr,
        "usage: %s <policy> [--json FILE|-] [--c FILE] [--quiet]\n"
        "  at least one output is required; '-' writes JSON to stdout\n",
        argv0);
}

int main(int argc, char **argv)
{
    const char *policy = NULL, *json_path = NULL, *c_path = NULL;
    int quiet = 0, i;
    long est;
    size_t k;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0 && i + 1 < argc)
            json_path = argv[++i];
        else if (strcmp(argv[i], "--c") == 0 && i + 1 < argc)
            c_path = argv[++i];
        else if (strcmp(argv[i], "--quiet") == 0)
            quiet = 1;
        else if (argv[i][0] == '-')
            { usage(argv[0]); return 1; }
        else if (policy == NULL)
            policy = argv[i];
        else
            { usage(argv[0]); return 1; }
    }
    if (policy == NULL || (json_path == NULL && c_path == NULL)) {
        usage(argv[0]);
        return 1;
    }

    for (k = 0; k < SC_COUNT; k++)
        g_by_nr[k] = &sc_table[k];
    qsort(g_by_nr, SC_COUNT, sizeof(g_by_nr[0]), by_nr_cmp);

    if (parse_policy(policy) != 0)
        return 2;
    warn_overlaps();

    est = estimate_insns();
    if (!quiet)
        fprintf(stderr, "estimate: %ld instructions (limit %d, entries "
                        "counted for the allow set)\n", est, INSNS_LIMIT);
    if (est > INSNS_LIMIT) {
        fprintf(stderr, "error: estimated filter too large (%ld > %d)\n",
                est, INSNS_LIMIT);
        return 2;
    }

    if (json_path != NULL) {
        FILE *fp = strcmp(json_path, "-") == 0 ? stdout : fopen(json_path, "w");
        if (fp == NULL) {
            fprintf(stderr, "%s: %s\n", json_path, strerror(errno));
            return 1;
        }
        if (emit_json(fp) != 0)
            return 1;
        if (fp != stdout)
            fclose(fp);
    }
    if (c_path != NULL) {
        FILE *fp = fopen(c_path, "w");
        if (fp == NULL) {
            fprintf(stderr, "%s: %s\n", c_path, strerror(errno));
            return 1;
        }
        if (emit_c(fp, policy) != 0)
            return 2;
        fclose(fp);
    }
    return 0;
}
