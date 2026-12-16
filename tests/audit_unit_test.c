#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include "../include/z_jail.h"

static int n_pass, n_fail;
static void check(const char *name, int cond){
	if(cond){ n_pass++; printf("  %-44s PASS\n", name); }
	else { n_fail++; printf("  %-44s FAIL\n", name); }
}

static int read_lines(const char *path, char lines[][256], int max_lines){
	FILE *f = fopen(path, "r");
	int n = 0;
	if(!f) return -1;
	while(n < max_lines && fgets(lines[n], 256, f)){
		size_t len = strlen(lines[n]);
		while(len > 0 && (lines[n][len-1] == '\n' || lines[n][len-1] == '\r'))
			lines[n][--len] = '\0';
		n++;
	}
	fclose(f);
	return n;
}

static int extract_prev(const char *line, char out[65]){
	const char *p = strstr(line, "\"prev\":\"");
	if(!p) return -1;
	memcpy(out, p + 8, 64);
	out[64] = '\0';
	return 0;
}

static void cleanup_file(const char *path){
	char cmd[1024];
	snprintf(cmd, sizeof(cmd), "chattr -a '%s' 2>/dev/null; rm -f '%s'", path, path);
	if(system(cmd) != 0){ /* best effort */ }
}

int main(void){
	char tmpl[] = "/tmp/zj_audit_unit_XXXXXX";
	char *dir = mkdtemp(tmpl);
	char path[1024], cmd[1200];
	char lines[4][256];
	char prev[65], expect[65];
	uint8_t digest[32];
	axiom_audit *a;
	int n;

	printf("=== Audit Unit Test ===\n");
	check("mkdtemp", dir != NULL);
	if(!dir) return 1;

	/* 1. nested parent creation + genesis anchor */
	snprintf(path, sizeof(path), "%s/a/b/audit.json", dir);
	a = axiom_audit_open(path);
	check("open creates nested parents", a != NULL);
	if(a){
		char rec[256];
		check("genesis prev_hash is zeros",
			strcmp(a->prev_hash_hex,
				"0000000000000000000000000000000000000000000000000000000000000000") == 0);
		snprintf(rec, sizeof(rec), "{\"n\":1,\"prev\":\"%s\"}", a->prev_hash_hex);
		check("write record 1", axiom_audit_write(a, "t", rec) == 0);
		axiom_audit_close(a);
	} else { check("write record 1 (skipped)", 0); }

	/* 2. chain: reopening loads hash of line 1 as the new anchor */
	a = axiom_audit_open(path);
	check("reopen loads prev_hash", a != NULL);
	if(a){
		char rec[256];
		snprintf(rec, sizeof(rec), "{\"n\":2,\"prev\":\"%s\"}", a->prev_hash_hex);
		check("write record 2", axiom_audit_write(a, "t", rec) == 0);
		axiom_audit_close(a);
	} else { check("write record 2 (skipped)", 0); }

	n = read_lines(path, lines, 4);
	check("two records on disk", n == 2);
	if(n == 2){
		axiom_blake2b_ctx ctx;
		axiom_blake2b_init(&ctx);
		axiom_blake2b_update(&ctx, lines[0], strlen(lines[0]));
		axiom_blake2b_final(&ctx, digest);
		axiom_hex_encode(digest, 32, expect);
		check("record2 prev == blake2b(record1)",
			extract_prev(lines[1], prev) == 0 && strcmp(prev, expect) == 0);
	}
	cleanup_file(path);

	/* 3. partial tail without newline gets terminated, not merged */
	snprintf(path, sizeof(path), "%s/partial.json", dir);
	{
		FILE *f = fopen(path, "w");
		check("seed partial tail", f != NULL);
		if(f){ fputs("{\"partial\":true}", f); fclose(f); }
	}
	a = axiom_audit_open(path);
	check("open with partial tail", a != NULL);
	if(a){
		char rec[256];
		snprintf(rec, sizeof(rec), "{\"n\":3,\"prev\":\"%s\"}", a->prev_hash_hex);
		check("write after partial tail", axiom_audit_write(a, "t", rec) == 0);
		axiom_audit_close(a);
	}
	n = read_lines(path, lines, 4);
	check("partial line terminated, records separate",
		n == 2 && strcmp(lines[0], "{\"partial\":true}") == 0 && lines[1][0] == '{');
	cleanup_file(path);

	/* 4. symlink at the audit path is refused, victim untouched */
	{
		char victim[1024], linkp[1024];
		FILE *f;
		snprintf(victim, sizeof(victim), "%s/victim.txt", dir);
		snprintf(linkp, sizeof(linkp), "%s/link.json", dir);
		f = fopen(victim, "w");
		if(f){ fputs("VICTIM", f); fclose(f); }
		check("symlink created", symlink(victim, linkp) == 0);
		a = axiom_audit_open(linkp);
		check("symlink audit open refused", a == NULL);
		if(a) axiom_audit_close(a);
		f = fopen(victim, "r");
		check("victim file unchanged", f != NULL);
		if(f){
			char buf[64] = {0};
			size_t r = fread(buf, 1, sizeof(buf)-1, f);
			fclose(f);
			check("victim content intact", r == 6 && strcmp(buf, "VICTIM") == 0);
		}
		cleanup_file(victim);
		snprintf(cmd, sizeof(cmd), "rm -f '%s'", linkp);
		if(system(cmd) != 0){ /* best effort */ }
	}

	/* 5. concurrent writers serialize: the child holds the audit lock
	   across two writes (sleeping in between); the parent's open must
	   block until the child closes, then anchor to the child's last
	   record — otherwise the chain would fork. */
	snprintf(path, sizeof(path), "%s/concurrent.json", dir);
	fflush(stdout);
	{
		pid_t pid = fork();
		check("fork concurrent writer", pid >= 0);
		if(pid == 0){
			axiom_audit *ca = axiom_audit_open(path);
			char rec[256];
			if(!ca) _exit(2);
			snprintf(rec, sizeof(rec), "{\"c\":1,\"prev\":\"%s\"}", ca->prev_hash_hex);
			if(axiom_audit_write(ca, "t", rec) != 0) _exit(3);
			usleep(300000); /* hold the lock across the gap */
			snprintf(rec, sizeof(rec), "{\"c\":2,\"prev\":\"%s\"}", ca->prev_hash_hex);
			if(axiom_audit_write(ca, "t", rec) != 0) _exit(4);
			axiom_audit_close(ca);
			_exit(0);
		}
		if(pid > 0){
			int st = 0;
			axiom_audit *pa;
			usleep(100000); /* child has opened, written c1, and holds the lock */
			pa = axiom_audit_open(path); /* must block until child closes */
			check("parent open after child lock", pa != NULL);
			if(pa){
				char rec[256];
				snprintf(rec, sizeof(rec), "{\"c\":3,\"prev\":\"%s\"}", pa->prev_hash_hex);
				check("parent write record 3", axiom_audit_write(pa, "t", rec) == 0);
				axiom_audit_close(pa);
			}
			check("child writer exited 0", waitpid(pid, &st, 0) > 0
				&& WIFEXITED(st) && WEXITSTATUS(st) == 0);
			n = read_lines(path, lines, 4);
			check("three concurrent records serialized", n == 3);
			if(n == 3){
				int chain_ok = 1, i;
				char expect_prev[65];
				memcpy(expect_prev,
					"0000000000000000000000000000000000000000000000000000000000000000", 65);
				for(i = 0; i < 3; i++){
					if(extract_prev(lines[i], prev) != 0 || strcmp(prev, expect_prev) != 0)
						chain_ok = 0;
					{
						axiom_blake2b_ctx ctx;
						axiom_blake2b_init(&ctx);
						axiom_blake2b_update(&ctx, lines[i], strlen(lines[i]));
						axiom_blake2b_final(&ctx, digest);
						axiom_hex_encode(digest, 32, expect_prev);
					}
				}
				check("concurrent chain links sequentially", chain_ok);
			}
		}
	}
	cleanup_file(path);

	/* 6. oversized last lines anchor to the FULL line hash (no cap):
	   a 70,000-byte tail and a >1 MiB tail must both load and append. */
	{
		char *big = malloc(1100000);
		check("big fixture buffer", big != NULL);
		if(big){
			FILE *f;
			axiom_blake2b_ctx ctx;
			memset(big, 'x', 70000);
			snprintf(path, sizeof(path), "%s/big64.json", dir);
			f = fopen(path, "w");
			if(f){ fputs("{\"first\":1}\n", f); fwrite(big, 1, 70000, f); fclose(f); }
			axiom_blake2b_init(&ctx);
			axiom_blake2b_update(&ctx, big, 70000);
			axiom_blake2b_final(&ctx, digest);
			axiom_hex_encode(digest, 32, expect);
			a = axiom_audit_open(path);
			check("70k tail: prev is full-line hash",
				a != NULL && strcmp(a->prev_hash_hex, expect) == 0);
			if(a){
				check("70k tail: append succeeds", axiom_audit_write(a, "t", "{\"n\":70}") == 0);
				axiom_audit_close(a);
			}
			memset(big, 'y', 1100000);
			snprintf(path, sizeof(path), "%s/big1m.json", dir);
			f = fopen(path, "w");
			if(f){ fwrite(big, 1, 1100000, f); fclose(f); }
			axiom_blake2b_init(&ctx);
			axiom_blake2b_update(&ctx, big, 1100000);
			axiom_blake2b_final(&ctx, digest);
			axiom_hex_encode(digest, 32, expect);
			a = axiom_audit_open(path);
			check(">1MiB tail: prev is full-line hash (no bricking)",
				a != NULL && strcmp(a->prev_hash_hex, expect) == 0);
			if(a){
				check(">1MiB tail: append succeeds", axiom_audit_write(a, "t", "{\"n\":big}") == 0);
				axiom_audit_close(a);
			}
			cleanup_file(path);
			snprintf(path, sizeof(path), "%s/big64.json", dir);
			cleanup_file(path);
			free(big);
		}
	}

	snprintf(cmd, sizeof(cmd), "chattr -a '%s/a/b/audit.json' '%s/partial.json' 2>/dev/null; rm -rf '%s'", dir, dir, dir);
	if(system(cmd) != 0){ /* best effort */ }

	printf("--- %d passed, %d failed ---\n", n_pass, n_fail);
	return n_fail > 0 ? 1 : 0;
}
