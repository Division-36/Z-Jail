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
static const sc_entry sc_table_x86_64[] = {
#include "syscalls_x86_64.inc"
};
static const sc_entry sc_table_aarch64[] = {
#include "syscalls_aarch64.inc"
};
#define SC_COUNT_OF(t) (sizeof(t) / sizeof((t)[0]))
#define SC_MAX 1024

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
    int enosys;      /* ENOSYS-fallback entry (preset or JSON import) */
    int has_conds;
    alt_t alts[MAX_ALTS];
    int nalts;
} sc_state;

static sc_state g_states[SC_MAX];
static const sc_entry *g_by_nr[SC_MAX];
static const sc_entry *g_table;
static size_t g_count;
static const char *g_arch_json = "SCMP_ARCH_X86_64";
static const char *g_arch_macro = "AUDIT_ARCH_X86_64";
static int g_arch_set;
static int g_directives_seen;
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

/* Name pairs that denote the same syscall under different per-arch
 * header names (canonical x86_64 name first). */
static const char *const g_aliases[][2] = {
    { "newfstatat", "fstatat" },
};

static int lookup(const char *name)
{
    size_t i, a;
    for (i = 0; i < g_count; i++)
        if (strcmp(g_table[i].name, name) == 0)
            return (int)i;
    for (a = 0; a < sizeof(g_aliases) / sizeof(g_aliases[0]); a++) {
        const char *partner = NULL;
        if (strcmp(g_aliases[a][0], name) == 0)
            partner = g_aliases[a][1];
        else if (strcmp(g_aliases[a][1], name) == 0)
            partner = g_aliases[a][0];
        if (partner == NULL)
            continue;
        for (i = 0; i < g_count; i++)
            if (strcmp(g_table[i].name, partner) == 0)
                return (int)i;
    }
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

/* Preset names resolve through lookup() into per-syscall enosys flags. */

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
            if (idx < 0) {
                fprintf(stderr, "warning: group %s: %s not present on "
                                "this architecture; skipped\n",
                        gname, g->members[i]);
                continue;
            }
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
        return fail("too many alternatives for syscall", g_table[idx].name);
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
            return fail("too many conditions", g_table[idx].name);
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
            /* An all-ones mask is just a low-32 equality; fold it so the
               text and JSON paths build the same internal rule. */
            if (c->v1 == UINT32_MAX) {
                c->op = OP_EQ;
                c->v1 = c->v2;
                c->v2 = 0;
            }
        } else {
            return fail("unsupported operator (eq|ne|mask|eq64)", tok[i]);
        }
        alt->nconds++;
    }
    st->nalts++;
    st->has_conds = 1;
    return 0;
}

/* ---- minimal strict JSON DOM parser (OCI profile import) ---- */
typedef enum { J_NULL, J_BOOL, J_NUM, J_STR, J_ARR, J_OBJ } jtype_t;
typedef struct jval {
    jtype_t t;
    double num;
    int boolean;
    char *str;
    struct jval **items;
    char **keys;
    size_t len, cap;
} jval_t;

typedef struct {
    const char *p;
    char err[160];
} jparser_t;

static void jerr(jparser_t *jp, const char *msg)
{
    snprintf(jp->err, sizeof(jp->err), "%s", msg);
}

static jval_t *jnew(jtype_t t)
{
    jval_t *v = calloc(1, sizeof(*v));
    if (v != NULL)
        v->t = t;
    return v;
}

static int jpush(jparser_t *jp, jval_t *arr, char *key, jval_t *item)
{
    if (arr->len == arr->cap) {
        size_t ncap = arr->cap != 0 ? arr->cap * 2 : 8;
        jval_t **ni = realloc(arr->items, ncap * sizeof(*ni));
        char **nk = NULL;
        if (ni == NULL) {
            jerr(jp, "out of memory");
            return -1;
        }
        arr->items = ni;
        if (arr->t == J_OBJ) {
            nk = realloc(arr->keys, ncap * sizeof(*nk));
            if (nk == NULL) {
                jerr(jp, "out of memory");
                return -1;
            }
            arr->keys = nk;
        }
        arr->cap = ncap;
    }
    arr->items[arr->len] = item;
    if (arr->t == J_OBJ)
        arr->keys[arr->len] = key;
    arr->len++;
    return 0;
}

static void jfree(jval_t *v)
{
    size_t i;
    if (v == NULL)
        return;
    for (i = 0; i < v->len; i++) {
        jfree(v->items[i]);
        if (v->t == J_OBJ)
            free(v->keys[i]);
    }
    free(v->items);
    free(v->keys);
    free(v->str);
    free(v);
}

static void jskip(jparser_t *jp)
{
    while (*jp->p == ' ' || *jp->p == '\t' || *jp->p == '\n' || *jp->p == '\r')
        jp->p++;
}

static char *jparse_str_raw(jparser_t *jp)
{
    size_t cap = 32, len = 0;
    char *out = malloc(cap);
    if (out == NULL) {
        jerr(jp, "out of memory");
        return NULL;
    }
    jp->p++; /* opening quote */
    while (*jp->p != '\0' && *jp->p != '"') {
        unsigned char c = (unsigned char)*jp->p++;
        if (c == '\\') {
            char e = *jp->p++;
            switch (e) {
            case '"': c = '"'; break;
            case '\\': c = '\\'; break;
            case '/': c = '/'; break;
            case 'b': c = '\b'; break;
            case 'f': c = '\f'; break;
            case 'n': c = '\n'; break;
            case 'r': c = '\r'; break;
            case 't': c = '\t'; break;
            case 'u': {
                unsigned cp = 0;
                int k;
                for (k = 0; k < 4; k++) {
                    char h = *jp->p++;
                    cp <<= 4;
                    if (h >= '0' && h <= '9') cp |= (unsigned)(h - '0');
                    else if (h >= 'a' && h <= 'f') cp |= (unsigned)(h - 'a' + 10);
                    else if (h >= 'A' && h <= 'F') cp |= (unsigned)(h - 'A' + 10);
                    else {
                        jerr(jp, "bad \\u escape");
                        free(out);
                        return NULL;
                    }
                }
                if (cp >= 0x80) {
                    jerr(jp, "non-ASCII \\u escape unsupported");
                    free(out);
                    return NULL;
                }
                c = (unsigned char)cp;
                break;
            }
            default:
                jerr(jp, "bad string escape");
                free(out);
                return NULL;
            }
        } else if (c < 0x20) {
            jerr(jp, "control character in string");
            free(out);
            return NULL;
        }
        if (len + 2 > cap) {
            char *no;
            cap *= 2;
            no = realloc(out, cap);
            if (no == NULL) {
                jerr(jp, "out of memory");
                free(out);
                return NULL;
            }
            out = no;
        }
        out[len++] = (char)c;
    }
    if (*jp->p != '"') {
        jerr(jp, "unterminated string");
        free(out);
        return NULL;
    }
    jp->p++;
    out[len] = '\0';
    return out;
}

static jval_t *jparse_value(jparser_t *jp, int depth);

static jval_t *jparse_number(jparser_t *jp)
{
    const char *s = jp->p;
    char *end = NULL;
    double d;
    jval_t *v;
    if (*jp->p == '-')
        jp->p++;
    if (*jp->p == '0') {
        jp->p++;
    } else if (isdigit((unsigned char)*jp->p)) {
        while (isdigit((unsigned char)*jp->p))
            jp->p++;
    } else {
        jerr(jp, "bad number");
        return NULL;
    }
    if (*jp->p == '.') {
        jp->p++;
        if (!isdigit((unsigned char)*jp->p)) {
            jerr(jp, "bad number");
            return NULL;
        }
        while (isdigit((unsigned char)*jp->p))
            jp->p++;
    }
    if (*jp->p == 'e' || *jp->p == 'E') {
        jp->p++;
        if (*jp->p == '+' || *jp->p == '-')
            jp->p++;
        if (!isdigit((unsigned char)*jp->p)) {
            jerr(jp, "bad number");
            return NULL;
        }
        while (isdigit((unsigned char)*jp->p))
            jp->p++;
    }
    d = strtod(s, &end);
    if (end != jp->p) {
        jerr(jp, "bad number");
        return NULL;
    }
    v = jnew(J_NUM);
    if (v == NULL) {
        jerr(jp, "out of memory");
        return NULL;
    }
    v->num = d;
    return v;
}

static jval_t *jparse_value(jparser_t *jp, int depth)
{
    jval_t *v;
    jskip(jp);
    if (depth > 64) {
        jerr(jp, "nesting too deep");
        return NULL;
    }
    switch (*jp->p) {
    case '{': {
        size_t i;
        jp->p++;
        v = jnew(J_OBJ);
        if (v == NULL) { jerr(jp, "out of memory"); return NULL; }
        jskip(jp);
        if (*jp->p == '}') {
            jp->p++;
            return v;
        }
        for (;;) {
            char *key;
            jval_t *item;
            jskip(jp);
            if (*jp->p != '"') {
                jerr(jp, "object key must be a string");
                jfree(v);
                return NULL;
            }
            key = jparse_str_raw(jp);
            if (key == NULL) {
                jfree(v);
                return NULL;
            }
            for (i = 0; i < v->len; i++) {
                if (strcmp(v->keys[i], key) == 0) {
                    jerr(jp, "duplicate object key");
                    free(key);
                    jfree(v);
                    return NULL;
                }
            }
            jskip(jp);
            if (*jp->p != ':') {
                jerr(jp, "expected ':'");
                free(key);
                jfree(v);
                return NULL;
            }
            jp->p++;
            item = jparse_value(jp, depth + 1);
            if (item == NULL) {
                free(key);
                jfree(v);
                return NULL;
            }
            if (jpush(jp, v, key, item) != 0) {
                free(key);
                jfree(item);
                jfree(v);
                return NULL;
            }
            jskip(jp);
            if (*jp->p == ',') {
                jp->p++;
                continue;
            }
            if (*jp->p == '}') {
                jp->p++;
                return v;
            }
            jerr(jp, "expected ',' or '}'");
            jfree(v);
            return NULL;
        }
    }
    case '[': {
        jp->p++;
        v = jnew(J_ARR);
        if (v == NULL) { jerr(jp, "out of memory"); return NULL; }
        jskip(jp);
        if (*jp->p == ']') {
            jp->p++;
            return v;
        }
        for (;;) {
            jval_t *item = jparse_value(jp, depth + 1);
            if (item == NULL) {
                jfree(v);
                return NULL;
            }
            if (jpush(jp, v, NULL, item) != 0) {
                jfree(item);
                jfree(v);
                return NULL;
            }
            jskip(jp);
            if (*jp->p == ',') {
                jp->p++;
                continue;
            }
            if (*jp->p == ']') {
                jp->p++;
                return v;
            }
            jerr(jp, "expected ',' or ']'");
            jfree(v);
            return NULL;
        }
    }
    case '"': {
        char *s = jparse_str_raw(jp);
        if (s == NULL)
            return NULL;
        v = jnew(J_STR);
        if (v == NULL) {
            jerr(jp, "out of memory");
            free(s);
            return NULL;
        }
        v->str = s;
        return v;
    }
    case 't':
        if (strncmp(jp->p, "true", 4) == 0) {
            jp->p += 4;
            v = jnew(J_BOOL);
            if (v != NULL)
                v->boolean = 1;
            return v;
        }
        break;
    case 'f':
        if (strncmp(jp->p, "false", 5) == 0) {
            jp->p += 5;
            v = jnew(J_BOOL);
            return v;
        }
        break;
    case 'n':
        if (strncmp(jp->p, "null", 4) == 0) {
            jp->p += 4;
            return jnew(J_NULL);
        }
        break;
    default:
        if (*jp->p == '-' || isdigit((unsigned char)*jp->p))
            return jparse_number(jp);
        break;
    }
    jerr(jp, "unexpected character");
    return NULL;
}

static jval_t *jparse_document(jparser_t *jp)
{
    jval_t *v = jparse_value(jp, 0);
    if (v == NULL)
        return NULL;
    jskip(jp);
    if (*jp->p != '\0') {
        jerr(jp, "trailing data after document");
        jfree(v);
        return NULL;
    }
    return v;
}

static const jval_t *jobj_get(const jval_t *o, const char *key)
{
    size_t i;
    if (o == NULL || o->t != J_OBJ)
        return NULL;
    for (i = 0; i < o->len; i++)
        if (strcmp(o->keys[i], key) == 0)
            return o->items[i];
    return NULL;
}

static int jnum_u32(const jval_t *v, uint32_t *out)
{
    double d;
    uint32_t u;
    if (v == NULL || v->t != J_NUM)
        return -1;
    d = v->num;
    if (d < 0 || d > 4294967295.0)
        return -1;
    u = (uint32_t)d;
    if ((double)u != d)
        return -1;
    *out = u;
    return 0;
}

static int import_json_policy(const char *path)
{
    FILE *fp = fopen(path, "rb");
    char *buf = NULL;
    long sz;
    jparser_t jp;
    jval_t *root = NULL;
    const jval_t *v;
    int rc = -1;
    size_t i;

    if (fp == NULL) {
        fprintf(stderr, "%s: %s\n", path, strerror(errno));
        return -1;
    }
    if (fseek(fp, 0, SEEK_END) != 0 || (sz = ftell(fp)) < 0 ||
        fseek(fp, 0, SEEK_SET) != 0) {
        fprintf(stderr, "%s: cannot size file\n", path);
        fclose(fp);
        return -1;
    }
    buf = malloc((size_t)sz + 1);
    if (buf == NULL) {
        fprintf(stderr, "%s: out of memory\n", path);
        fclose(fp);
        return -1;
    }
    if (sz > 0 && fread(buf, 1, (size_t)sz, fp) != (size_t)sz) {
        fprintf(stderr, "%s: short read\n", path);
        free(buf);
        fclose(fp);
        return -1;
    }
    fclose(fp);
    buf[sz] = '\0';

    jp.p = buf;
    jp.err[0] = '\0';
    root = jparse_document(&jp);
    if (root == NULL) {
        fprintf(stderr, "%s: json: %s\n", path,
                jp.err[0] != '\0' ? jp.err : "parse error");
        goto out;
    }
    if (root->t != J_OBJ) {
        fprintf(stderr, "%s: json: root must be an object\n", path);
        goto out;
    }

    /* Architecture selection (must precede name resolution). */
    {
        int have_x64 = 0, have_arm = 0;
        const jval_t *archs = jobj_get(root, "architectures");
        if (archs != NULL) {
            if (archs->t != J_ARR) {
                fprintf(stderr, "%s: json: architectures must be an array\n", path);
                goto out;
            }
            for (i = 0; i < archs->len; i++) {
                const jval_t *a = archs->items[i];
                if (a->t != J_STR) {
                    fprintf(stderr, "%s: json: architecture must be a string\n", path);
                    goto out;
                }
                if (strcmp(a->str, "SCMP_ARCH_X86_64") == 0)
                    have_x64 = 1;
                else if (strcmp(a->str, "SCMP_ARCH_AARCH64") == 0)
                    have_arm = 1;
            }
            if (have_x64 && have_arm) {
                fprintf(stderr, "%s: json: multi-arch profiles are not "
                                "supported in v1; split per architecture\n", path);
                goto out;
            }
            if (!have_x64 && !have_arm) {
                fprintf(stderr, "%s: json: no supported architecture "
                                "(want SCMP_ARCH_X86_64 or SCMP_ARCH_AARCH64)\n", path);
                goto out;
            }
        } else {
            fprintf(stderr, "warning: %s: no architectures field; "
                            "assuming x86_64\n", path);
            have_x64 = 1;
        }
        if (have_arm) {
            g_table = sc_table_aarch64;
            g_count = SC_COUNT_OF(sc_table_aarch64);
            g_arch_json = "SCMP_ARCH_AARCH64";
            g_arch_macro = "AUDIT_ARCH_AARCH64";
        } else {
            g_table = sc_table_x86_64;
            g_count = SC_COUNT_OF(sc_table_x86_64);
            g_arch_json = "SCMP_ARCH_X86_64";
            g_arch_macro = "AUDIT_ARCH_X86_64";
        }
        if (g_count > SC_MAX) {
            fprintf(stderr, "%s: json: syscall table larger than supported\n", path);
            goto out;
        }
        g_arch_set = 1;
    }

    /* Default action. */
    v = jobj_get(root, "defaultAction");
    if (v == NULL || v->t != J_STR) {
        fprintf(stderr, "%s: json: defaultAction (string) is required\n", path);
        goto out;
    }
    {
        const jval_t *de = jobj_get(root, "defaultErrnoRet");
        uint32_t den = 1;
        if (de != NULL && jnum_u32(de, &den) != 0) {
            fprintf(stderr, "%s: json: bad defaultErrnoRet\n", path);
            goto out;
        }
        if (strcmp(v->str, "SCMP_ACT_KILL_PROCESS") == 0 ||
            strcmp(v->str, "SCMP_ACT_KILL") == 0 ||
            strcmp(v->str, "SCMP_ACT_KILL_THREAD") == 0) {
            g_default_kind = DEF_KILL;
        } else if (strcmp(v->str, "SCMP_ACT_ERRNO") == 0) {
            if (den > 0xffff) {
                fprintf(stderr, "%s: json: defaultErrnoRet out of range\n", path);
                goto out;
            }
            g_default_kind = DEF_ERRNO;
            g_default_errno = (int)den;
        } else if (strcmp(v->str, "SCMP_ACT_ALLOW") == 0) {
            fprintf(stderr, "%s: json: defaultAction ALLOW is not supported "
                            "in v1 (deny-subtract mode is phase 2)\n", path);
            goto out;
        } else {
            fprintf(stderr, "%s: json: unsupported defaultAction: %s\n",
                    path, v->str);
            goto out;
        }
    }

    /* Syscall entries. */
    v = jobj_get(root, "syscalls");
    if (v != NULL) {
        if (v->t != J_ARR) {
            fprintf(stderr, "%s: json: syscalls must be an array\n", path);
            goto out;
        }
        for (i = 0; i < v->len; i++) {
            const jval_t *e = v->items[i];
            const jval_t *names, *action, *args, *er;
            size_t ni;
            int act; /* 0 allow, 1 enosys, 2 deny */
            if (e->t != J_OBJ) {
                fprintf(stderr, "%s: json: syscall entry must be an object\n", path);
                goto out;
            }
            names = jobj_get(e, "names");
            action = jobj_get(e, "action");
            args = jobj_get(e, "args");
            er = jobj_get(e, "errnoRet");
            if (names == NULL || names->t != J_ARR || names->len == 0 ||
                action == NULL || action->t != J_STR) {
                fprintf(stderr, "%s: json: entry needs names[] and action\n", path);
                goto out;
            }
            if (args != NULL && args->t != J_ARR) {
                fprintf(stderr, "%s: json: args must be an array\n", path);
                goto out;
            }
            if (strcmp(action->str, "SCMP_ACT_ALLOW") == 0) {
                act = 0;
            } else if (strcmp(action->str, "SCMP_ACT_ERRNO") == 0) {
                uint32_t n = 0;
                if (er != NULL && jnum_u32(er, &n) != 0) {
                    fprintf(stderr, "%s: json: bad errnoRet\n", path);
                    goto out;
                }
                if (er != NULL && n == 38) {
                    act = 1;
                } else if (er == NULL ||
                           (g_default_kind == DEF_ERRNO &&
                            (int)n == g_default_errno)) {
                    act = 2;
                } else {
                    fprintf(stderr, "%s: json: ERRNO(%u) entries are not "
                                    "supported in v1 (only ENOSYS/38 "
                                    "fallbacks and default-errno denies)\n",
                            path, n);
                    goto out;
                }
            } else if (strcmp(action->str, "SCMP_ACT_KILL_PROCESS") == 0 ||
                       strcmp(action->str, "SCMP_ACT_KILL") == 0 ||
                       strcmp(action->str, "SCMP_ACT_KILL_THREAD") == 0) {
                act = 2;
            } else {
                fprintf(stderr, "%s: json: unsupported action: %s\n",
                        path, action->str);
                goto out;
            }
            if (act != 0 && args != NULL && args->len > 0) {
                fprintf(stderr, "%s: json: args on a non-ALLOW entry are "
                                "not supported\n", path);
                goto out;
            }
            for (ni = 0; ni < names->len; ni++) {
                const jval_t *nm = names->items[ni];
                int idx;
                sc_state *st;
                if (nm->t != J_STR) {
                    fprintf(stderr, "%s: json: syscall name must be a string\n", path);
                    goto out;
                }
                idx = lookup(nm->str);
                if (idx < 0) {
                    fprintf(stderr, "%s: json: unknown syscall: %s\n",
                            path, nm->str);
                    goto out;
                }
                st = &g_states[idx];
                if (act == 2) {
                    st->denied = 1;
                } else if (act == 1) {
                    st->enosys = 1;
                } else if (args == NULL || args->len == 0) {
                    st->plain_allow = 1;
                } else {
                    alt_t *alt;
                    size_t ai;
                    if (st->nalts >= MAX_ALTS) {
                        fprintf(stderr, "%s: json: too many alternatives "
                                        "for %s\n", path, nm->str);
                        goto out;
                    }
                    alt = &st->alts[st->nalts];
                    alt->nconds = 0;
                    for (ai = 0; ai < args->len; ai++) {
                        const jval_t *aj = args->items[ai];
                        const jval_t *jidx, *jop, *jval, *jval2;
                        uint32_t ix, val;
                        cond_t *c;
                        if (aj->t != J_OBJ) {
                            fprintf(stderr, "%s: json: arg must be an object\n", path);
                            goto out;
                        }
                        jidx = jobj_get(aj, "index");
                        jop = jobj_get(aj, "op");
                        jval = jobj_get(aj, "value");
                        jval2 = jobj_get(aj, "valueTwo");
                        if (jnum_u32(jidx, &ix) != 0 || ix > 5 ||
                            jop == NULL || jop->t != J_STR ||
                            jnum_u32(jval, &val) != 0) {
                            fprintf(stderr, "%s: json: bad arg entry for %s\n",
                                    path, nm->str);
                            goto out;
                        }
                        if (alt->nconds >= MAX_CONDS) {
                            fprintf(stderr, "%s: json: too many arg "
                                            "conditions for %s\n", path, nm->str);
                            goto out;
                        }
                        c = &alt->conds[alt->nconds];
                        c->arg = (int)ix;
                        c->v2 = 0;
                        if (strcmp(jop->str, "SCMP_CMP_EQ") == 0) {
                            c->op = OP_EQ64;
                            c->v1 = val;
                        } else if (strcmp(jop->str, "SCMP_CMP_NE") == 0) {
                            c->op = OP_NE;
                            c->v1 = val;
                            fprintf(stderr, "warning: SCMP_CMP_NE on %s "
                                            "compares 64 bits in OCI but "
                                            "the C profile checks the low "
                                            "32 bits\n", nm->str);
                        } else if (strcmp(jop->str, "SCMP_CMP_MASKED_EQ") == 0) {
                            uint32_t exp2;
                            if (jval2 == NULL) {
                                fprintf(stderr, "%s: json: MASKED_EQ "
                                                "needs valueTwo\n", path);
                                goto out;
                            }
                            if (jnum_u32(jval2, &exp2) != 0) {
                                fprintf(stderr, "%s: json: MASKED_EQ "
                                                "valueTwo must be a u32 "
                                                "integer\n", path);
                                goto out;
                            }
                            if (val == UINT32_MAX) {
                                c->op = OP_EQ;
                                c->v1 = exp2;
                            } else {
                                c->op = OP_MASK;
                                c->v1 = val;    /* value  = mask (datum_a) */
                                c->v2 = exp2;   /* valueTwo = expected (datum_b) */
                            }
                        } else {
                            fprintf(stderr, "%s: json: unsupported arg op "
                                            "for %s: %s (v1: EQ, NE, "
                                            "MASKED_EQ)\n",
                                    path, nm->str, jop->str);
                            goto out;
                        }
                        alt->nconds++;
                    }
                    st->nalts++;
                    st->has_conds = 1;
                }
            }
        }
    }
    rc = 0;
out:
    jfree(root);
    free(buf);
    return rc;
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
        if (strcmp(tok[0], "arch") != 0)
            g_directives_seen++;

        if (strcmp(tok[0], "arch") == 0) {
            if (ntok != 2) {
                fclose(fp);
                return fail("usage: arch <x86_64|aarch64>", "?");
            }
            if (g_directives_seen > 0) {
                fclose(fp);
                return fail("arch must be the first directive", tok[1]);
            }
            if (g_arch_set) {
                fclose(fp);
                return fail("duplicate arch directive", tok[1]);
            }
            if (strcmp(tok[1], "x86_64") == 0) {
                g_table = sc_table_x86_64;
                g_count = SC_COUNT_OF(sc_table_x86_64);
                g_arch_json = "SCMP_ARCH_X86_64";
                g_arch_macro = "AUDIT_ARCH_X86_64";
            } else if (strcmp(tok[1], "aarch64") == 0) {
                g_table = sc_table_aarch64;
                g_count = SC_COUNT_OF(sc_table_aarch64);
                g_arch_json = "SCMP_ARCH_AARCH64";
                g_arch_macro = "AUDIT_ARCH_AARCH64";
            } else {
                fclose(fp);
                return fail("unsupported arch (v1: x86_64, aarch64)", tok[1]);
            }
            if (g_count > SC_MAX) {
                fclose(fp);
                return fail("syscall table larger than supported", tok[1]);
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
            {
                int p;
                for (p = 0; g_enosys_preset[p] != NULL; p++) {
                    int idx = lookup(g_enosys_preset[p]);
                    if (idx >= 0)
                        g_states[idx].enosys = 1;
                }
            }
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
        return fail("missing arch directive", "add: arch <x86_64|aarch64>");
    return 0;
}

/* Effective action for a table entry after deny/preset resolution. */
static int effective_action(int idx)
{
    const sc_state *st = &g_states[idx];
    if (st->denied)
        return -1;
    if (st->enosys)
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
    for (i = 0; i < g_count; i++) {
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
    for (i = 0; i < g_count; i++) {
        const sc_state *st = &g_states[i];
        if (st->denied && (st->plain_allow || st->has_conds))
            fprintf(stderr, "warning: %s is both allowed and denied; "
                            "deny wins\n", g_table[i].name);
        if (st->plain_allow && st->has_conds)
            fprintf(stderr, "warning: %s has both an unconditional allow "
                            "and argument rules; the rules are shadowed\n",
                    g_table[i].name);
    }
    for (i = 0; i < g_count; i++) {
        const sc_state *st = &g_states[i];
        int a, k, ne = 0;
        for (a = 0; a < st->nalts && !ne; a++)
            for (k = 0; k < st->alts[a].nconds; k++)
                if (st->alts[a].conds[k].op == OP_NE) { ne = 1; break; }
        if (ne)
            fprintf(stderr, "warning: NE rule for %s: OCI SCMP_CMP_NE "
                            "compares all 64 bits while the C profile "
                            "checks the low 32 bits; JSON and C differ "
                            "for 64-bit arguments\n",
                    g_table[i].name);
    }
    if (g_preset_enosys) {
        int p;
        for (p = 0; g_enosys_preset[p] != NULL; p++)
            if (lookup(g_enosys_preset[p]) < 0)
                fprintf(stderr, "warning: preset syscall %s not present "
                                "on this architecture; skipped\n",
                        g_enosys_preset[p]);
    }
}

static void json_cond(FILE *fp, const cond_t *c)
{
    switch (c->op) {
    case OP_EQ:
        /* Low-32-bit equality: (arg & 0xffffffff) == v1 in OCI/libseccomp. */
        fprintf(fp, "{\"index\": %d, \"value\": %" PRIu32
                    ", \"valueTwo\": %" PRIu32
                    ", \"op\": \"SCMP_CMP_MASKED_EQ\"}",
                c->arg, UINT32_MAX, c->v1);
        break;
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

    fprintf(fp, "{\n  \"defaultAction\": \"%s\"",
            g_default_kind == DEF_KILL ? "SCMP_ACT_KILL_PROCESS"
                                       : "SCMP_ACT_ERRNO");
    if (g_default_kind == DEF_ERRNO)
        fprintf(fp, ",\n  \"defaultErrnoRet\": %d", g_default_errno);
    fprintf(fp, ",\n  \"architectures\": [\"%s\"],\n"
                "  \"syscalls\": [\n", g_arch_json);

    /* Objects are separated by commas; an empty plain-allow group is
       omitted entirely (an OCI names array must be non-empty). */
    int obj = 0;
    #define OBJ_SEP (obj ? ",\n    " : "    ")

    /* Plain unconditional allows, grouped, in nr order. */
    {
        int nplain = 0;
        for (i = 0; i < g_count; i++) {
            int idx = (int)(g_by_nr[i] - g_table);
            const sc_state *st = &g_states[idx];
            if (effective_action(idx) == ACT_ALLOW && !st->has_conds)
                nplain++;
        }
        if (nplain > 0) {
            int any = 0;
            fprintf(fp, "%s{\"names\": [", OBJ_SEP);
            for (i = 0; i < g_count; i++) {
                int idx = (int)(g_by_nr[i] - g_table);
                const sc_state *st = &g_states[idx];
                if (effective_action(idx) == ACT_ALLOW && !st->has_conds) {
                    fprintf(fp, "%s\"%s\"", any ? ", " : "", g_table[idx].name);
                    any = 1;
                }
            }
            fprintf(fp, "], \"action\": \"SCMP_ACT_ALLOW\"}");
            obj++;
        }
    }

    /* ENOSYS entries (preset or imported), grouped. */
    {
        int have_enosys = 0;
        size_t k2;
        for (k2 = 0; k2 < g_count; k2++)
            if (effective_action((int)k2) == ACT_ENOSYS)
                have_enosys = 1;
        if (have_enosys) {
            int any = 0;
            fprintf(fp, "%s{\"names\": [", OBJ_SEP);
            for (i = 0; i < g_count; i++) {
                int idx = (int)(g_by_nr[i] - g_table);
                if (effective_action(idx) == ACT_ENOSYS) {
                    fprintf(fp, "%s\"%s\"", any ? ", " : "", g_table[idx].name);
                    any = 1;
                }
            }
            fprintf(fp, "], \"action\": \"SCMP_ACT_ERRNO\", \"errnoRet\": 38}");
            obj++;
        }
    }

    /* Argument-ruled alternatives, one entry each. */
    for (i = 0; i < g_count; i++) {
        int idx = (int)(g_by_nr[i] - g_table);
        const sc_state *st = &g_states[idx];
        int a, k;
        if (effective_action(idx) != ACT_ALLOW || !st->has_conds)
            continue;
        for (a = 0; a < st->nalts; a++) {
            fprintf(fp, "%s{\"names\": [\"%s\"], "
                        "\"action\": \"SCMP_ACT_ALLOW\", \"args\": [",
                    OBJ_SEP, g_table[idx].name);
            for (k = 0; k < st->alts[a].nconds; k++) {
                fprintf(fp, "%s", k ? ", " : "");
                json_cond(fp, &st->alts[a].conds[k]);
            }
            fprintf(fp, "]}");
            obj++;
        }
        if (st->plain_allow) {
            fprintf(fp, "%s{\"names\": [\"%s\"], "
                        "\"action\": \"SCMP_ACT_ALLOW\"}",
                    OBJ_SEP, g_table[idx].name);
            obj++;
        }
    }
    #undef OBJ_SEP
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
    fprintf(fp, "{ .nr = %d, .arch = %s, .arg_idx = %d, "
                ".value = 0x%x, .mask = 0x%x, .hi_zero = %d, .invert = %d }",
            nr, g_arch_macro, c->arg, value, mask, hi_zero, invert);
}

static int emit_c(FILE *fp, const char *srcname)
{
    size_t i;
    long entries = 0, argrules = 0;

    /* The C emitter is allow-or-kill: ENOSYS cannot be expressed. */
    for (i = 0; i < g_count; i++)
        if (effective_action((int)i) == ACT_ENOSYS) {
            fprintf(stderr, "error: %s would be ENOSYS but the C emitter "
                            "only allows or kills; use JSON output or "
                            "remove the ENOSYS entries\n",
                    g_table[i].name);
            return -1;
        }
    if (g_default_kind == DEF_ERRNO)
        fprintf(stderr, "warning: default errno(%d) is not representable "
                        "in the C table; the emitter terminates with KILL "
                        "(JSON output keeps ERRNO)\n",
                g_default_errno);
    fprintf(fp, "/* generated by seccomp-profile-generator from %s;\n"
                " * do not edit by hand. Compile as its own translation\n"
                " * unit and link with src/seccomp_bpf.c built with\n"
                " * -DZJAIL_GENERATED_PROFILE (tests/gen_profile_test.c). */\n"
                "#include <stdint.h>\n"
                "#include <linux/audit.h>\n"
                "#include \"seccomp_bpf.h\"\n\n",
            srcname);
    fprintf(fp, "const seccomp_rule gen_profile[] = {\n");
    for (i = 0; i < g_count; i++) {
        int idx = (int)(g_by_nr[i] - g_table);
        const sc_state *st = &g_states[idx];
        int nr = g_table[idx].nr;
        int a, k;
        if (effective_action(idx) != ACT_ALLOW)
            continue;
        if (st->has_conds) {
            for (a = 0; a < st->nalts; a++) {
                fprintf(fp, "    { .nr = %d, .arch = %s, "
                            ".arg_count = %d, .arg_rules = { ",
                        nr, g_arch_macro, st->alts[a].nconds);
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
        fprintf(fp, "    { .nr = %d, .arch = %s, "
                    ".arg_count = 0 },\n", nr, g_arch_macro);
        entries++;
    }
    fprintf(fp, "};\n");
    fprintf(fp, "const int gen_profile_size = %ld;\n", entries);
    fprintf(fp, "const int gen_arg_rules_size = %ld;\n", argrules);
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

    {
        FILE *probe = fopen(policy, "r");
        int ch = EOF, is_json = 0;
        if (probe != NULL) {
            do {
                ch = fgetc(probe);
            } while (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r');
            is_json = (ch == '{');
            fclose(probe);
        }
        if ((is_json ? import_json_policy(policy)
                     : parse_policy(policy)) != 0)
            return 2;
    }
    for (k = 0; k < g_count; k++)
        g_by_nr[k] = &g_table[k];
    qsort(g_by_nr, g_count, sizeof(g_by_nr[0]), by_nr_cmp);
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
