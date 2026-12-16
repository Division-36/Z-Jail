#pragma once

typedef struct {
    char     *path;
    int       fd;
    time_t    start_time;
    /* 1 if FS_APPEND_FL was successfully applied to the audit file — the
     * "chattr +a" inode flag. Recorded so each audit record can attest to it. */
    int       append_only;
    /* Rolling hash chain: BLAKE2b-256 (hex) of the previous audit record's
     * JSON line, or 64 zeros for the genesis (first) record. Each record
     * commits to its predecessor so deletion, reordering or in-place edits
     * are detectable by an external verifier. */
    char      prev_hash_hex[65];
    int       needs_newline; /* existing file ends without '\n': terminate
                                the partial last line before appending */
} axiom_audit;

axiom_audit *axiom_audit_open(const char *path);
int axiom_audit_reload_locked(axiom_audit *audit); /* caller holds the flock */
int axiom_audit_write(axiom_audit *audit,
    const char *table, const char *json);
int axiom_audit_close(axiom_audit *audit);
