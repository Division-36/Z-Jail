#include "z_jail.h"
#include <time.h>
#include <sys/file.h>
#include <sys/ioctl.h>

/* Inode append-only flag (the "a" in chattr +a). Defined locally so we do not
 * have to pull in <linux/fs.h>, which can clash with libc mount/stat headers.
 * The numeric values are stable kernel ABI. */
#ifndef FS_APPEND_FL
#define FS_APPEND_FL 0x00000020
#endif
#ifndef FS_IOC_GETFLAGS
#  ifdef _IOR
#    define FS_IOC_GETFLAGS _IOR('f', 1, long)
#  else
#    define FS_IOC_GETFLAGS 0x80086601UL
#  endif
#endif
#ifndef FS_IOC_SETFLAGS
#  ifdef _IOW
#    define FS_IOC_SETFLAGS _IOW('f', 2, long)
#  else
#    define FS_IOC_SETFLAGS 0x40086602UL
#  endif
#endif

/* openat2(2) with RESOLVE_NO_SYMLINKS refuses to traverse a symlink in ANY
 * path component, not just the final one that O_NOFOLLOW guards. Available on
 * Linux >= 5.6; we fall back to an O_NOFOLLOW open() when it is missing. */
#if defined(__has_include)
#  if __has_include(<linux/openat2.h>)
#    include <linux/openat2.h>
#    define AXIOM_HAVE_OPENAT2_HDR 1
#  endif
#endif
#ifndef RESOLVE_NO_SYMLINKS
#define RESOLVE_NO_SYMLINKS 0x04ULL
#endif
#if defined(SYS_openat2)
#  ifndef AXIOM_HAVE_OPENAT2_HDR
struct open_how { uint64_t flags; uint64_t mode; uint64_t resolve; };
#  endif
#  define AXIOM_USE_OPENAT2 1
#endif

static const char AXIOM_GENESIS_HASH[65] =
    "0000000000000000000000000000000000000000000000000000000000000000";

static int read_exact_at(int fd, void *buf, size_t len, off_t off)
{
    size_t done = 0;
    while (done < len) {
        ssize_t r = pread(fd, (uint8_t *)buf + done, len - done, off + (off_t)done);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return -1;
        done += (size_t)r;
    }
    return 0;
}

/* Anchor prev_hash to the last complete line of the audit file: hash the
 * full line (streaming, backward chunk scan, no size cap) so a long last
 * line anchors correctly instead of hashing a suffix. Returns 0 on success
 * (genesis for an empty/newline-only file), -1 on I/O error. Resets
 * needs_newline and the genesis anchor on entry (reload-safe). The caller
 * must hold the exclusive flock on fd (see axiom_audit_open), so the tail
 * read and the subsequent append are atomic w.r.t. other writers. */
static int audit_load_prev_hash(axiom_audit *audit, int fd)
{
    uint8_t buf[8192];
    axiom_blake2b_ctx ctx;
    memset(buf, 0, sizeof(buf));
    uint8_t digest[AXIOM_BLAKE2B_OUT_LEN];
    off_t size, pos, end, line_start;
    uint8_t last = 0;

    memcpy(audit->prev_hash_hex, AXIOM_GENESIS_HASH, sizeof(AXIOM_GENESIS_HASH));
    audit->needs_newline = 0;

    size = lseek(fd, 0, SEEK_END);
    if (size < 0) return -1;
    if (size == 0) return 0;

    if (read_exact_at(fd, &last, 1, size - 1) < 0) return -1;
    if (last != '\n') audit->needs_newline = 1;

    /* effective_end: one past the last byte that is not '\r'/'\n'. */
    end = size;
    while (end > 0) {
        off_t want = end < (off_t)sizeof(buf) ? end : (off_t)sizeof(buf);
        off_t chunk = end - want;
        off_t i;
        if (read_exact_at(fd, buf, (size_t)want, chunk) < 0) return -1;
        for (i = want - 1; i >= 0; i--) {
            if (buf[i] != '\n' && buf[i] != '\r') { end = chunk + i + 1; goto have_end; }
        }
        end = chunk;
    }
    return 0; /* file of only newlines: genesis anchor stands */
have_end:

    /* line_start: one past the last '\n' before effective_end (or 0). */
    line_start = 0;
    pos = end;
    while (pos > 0) {
        off_t want = pos < (off_t)sizeof(buf) ? pos : (off_t)sizeof(buf);
        off_t chunk = pos - want;
        off_t i;
        if (read_exact_at(fd, buf, (size_t)want, chunk) < 0) return -1;
        for (i = want - 1; i >= 0; i--) {
            if (buf[i] == '\n') { line_start = chunk + i + 1; goto have_start; }
        }
        pos = chunk;
    }
have_start:

    axiom_blake2b_init(&ctx);
    pos = line_start;
    while (pos < end) {
        off_t want = (end - pos) < (off_t)sizeof(buf) ? (end - pos) : (off_t)sizeof(buf);
        if (read_exact_at(fd, buf, (size_t)want, pos) < 0) return -1;
        axiom_blake2b_update(&ctx, buf, (size_t)want);
        pos += want;
    }
    axiom_blake2b_final(&ctx, digest);
    axiom_hex_encode(digest, AXIOM_BLAKE2B_OUT_LEN, audit->prev_hash_hex);
    return 0;
}

/* Open (creating if needed) the audit file by walking its parent
 * components from a pinned dirfd: each component is opened with
 * O_NOFOLLOW from its pinned parent, so a symlink component fails closed
 * before anything is created through it, on every kernel >= 5.4. The
 * final file is opened relative to the pinned parent directory. */
static int audit_open_pinned(const char *path)
{
    char *copy, *slash, *base, *p;
    int cur, fd, saved;
    copy = strdup(path);
    if (!copy) return -1;
    slash = strrchr(copy, '/');
    base = slash ? slash + 1 : copy;

    if (slash && slash != copy) {
        *slash = '\0';
        cur = open(path[0] == '/' ? "/" : ".", O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        if (cur < 0) { saved = errno; free(copy); errno = saved; return -1; }
        p = copy;
        if (*p == '/') p++;
        while (*p) {
            char *next = strchr(p, '/');
            size_t clen = next ? (size_t)(next - p) : strlen(p);
            char comp[256];
            int nf;
            if (clen == 0) { p = next + 1; continue; }
            if (clen >= sizeof(comp)) { close(cur); free(copy); errno = ENAMETOOLONG; return -1; }
            memcpy(comp, p, clen);
            comp[clen] = '\0';
            nf = openat(cur, comp, O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
            if (nf < 0 && errno == ENOENT) {
                if (mkdirat(cur, comp, 0700) < 0 && errno != EEXIST) {
                    saved = errno; close(cur); free(copy); errno = saved; return -1;
                }
                nf = openat(cur, comp, O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
            }
            if (nf < 0) { saved = errno; close(cur); free(copy); errno = saved; return -1; }
            close(cur);
            cur = nf;
            if (!next) break;
            p = next + 1;
        }
    } else if (slash == copy) {
        cur = open("/", O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        if (cur < 0) { saved = errno; free(copy); errno = saved; return -1; }
    } else {
        cur = open(".", O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        if (cur < 0) { saved = errno; free(copy); errno = saved; return -1; }
    }

#ifdef AXIOM_USE_OPENAT2
    {
        struct open_how how;
        memset(&how, 0, sizeof(how));
        how.flags   = (uint64_t)(O_RDWR|O_CREAT|O_APPEND|O_CLOEXEC);
        how.mode    = 0600;
        how.resolve = RESOLVE_NO_SYMLINKS;
        fd = (int)syscall(SYS_openat2, cur, base, &how, sizeof(how));
        if (fd >= 0) { close(cur); free(copy); return fd; }
        if (errno != ENOSYS && errno != EINVAL && errno != EPERM) {
            saved = errno; close(cur); free(copy); errno = saved; return -1;
        }
        axiom_log(LOG_WARN, "audit: openat2 unavailable, falling back to O_NOFOLLOW for %s\n", path);
    }
#endif
    fd = openat(cur, base, O_RDWR|O_CREAT|O_APPEND|O_NOFOLLOW|O_CLOEXEC, 0600);
    saved = errno;
    close(cur);
    free(copy);
    errno = saved;
    return fd;
}

/* Make the audit file append-only at the filesystem level (ext4/xfs/btrfs).
 * Once set, even the owner cannot truncate or overwrite existing bytes; only a
 * process holding CAP_LINUX_IMMUTABLE can clear the flag. This is best-effort:
 * on filesystems without flag support, or without the capability, it degrades
 * gracefully so auditing still works (without the tamper resistance).
 * Returns 1 if the flag is actually set on the inode, 0 otherwise. */
static int audit_set_append_only(int fd, const char *path)
{
    int flags = 0;
    if (ioctl(fd, (unsigned long)FS_IOC_GETFLAGS, &flags) != 0)
        return 0;
    if (flags & FS_APPEND_FL)
        return 1;
    flags |= FS_APPEND_FL;
    if (ioctl(fd, (unsigned long)FS_IOC_SETFLAGS, &flags) != 0) {
        axiom_log(LOG_WARN,
            "audit: append-only (chattr +a) not applied to %s: %s\n",
            path, strerror(errno));
        return 0;
    }
    return 1;
}

axiom_audit *axiom_audit_open(const char *path)
{
    axiom_audit *audit;

    audit = calloc(1, sizeof(*audit));
    if (!audit) return NULL;

    audit->path = strdup(path);
    if (!audit->path) { free(audit); return NULL; }

    audit->fd = audit_open_pinned(path);
    if (audit->fd < 0) {
        axiom_log(LOG_ERROR, "audit: cannot open %s: %s\n", path, strerror(errno));
        free(audit->path); free(audit); return NULL;
    }

    /* Serialize writers for the handle's whole lifetime (released on
       close): load-then-append must be atomic or concurrent runs with
       the same basename would fork the hash chain. Callers that only
       need the append critical section may drop and retake this lock
       around their work (see axiom_audit_reload_locked). */
    if (flock(audit->fd, LOCK_EX) < 0) {
        axiom_log(LOG_ERROR, "audit: cannot lock %s: %s\n", path, strerror(errno));
        close(audit->fd);
        free(audit->path); free(audit); return NULL;
    }
    if (audit_load_prev_hash(audit, audit->fd) < 0) {
        axiom_log(LOG_ERROR, "audit: cannot load tail of %s: %s\n", path, strerror(errno));
        close(audit->fd);
        free(audit->path); free(audit); return NULL;
    }

    fchmod(audit->fd, 0600);
    audit->append_only = audit_set_append_only(audit->fd, path);
    audit->start_time = time(NULL);
    return audit;
}

/* Reload prev_hash from the file tail. The caller must hold the audit
 * flock (axiom_audit_open takes it; z_jail drops and retakes it around
 * the guest lifetime). Returns 0 on success, -1 on I/O error. */
int axiom_audit_reload_locked(axiom_audit *audit)
{
    if (!audit || audit->fd < 0) return -1;
    return audit_load_prev_hash(audit, audit->fd);
}

int axiom_audit_write(axiom_audit *audit, const char *table, const char *json)
{
    char buf[65536];
    axiom_blake2b_ctx ctx;
    uint8_t digest[AXIOM_BLAKE2B_OUT_LEN];
    int n;
    ssize_t w;
    (void)table;

    if (audit->needs_newline) {
        n = snprintf(buf, sizeof(buf), "\n%s\n", json);
    } else {
        n = snprintf(buf, sizeof(buf), "%s\n", json);
    }
    if (n < 0 || (size_t)n >= sizeof(buf)) {
        axiom_log(LOG_ERROR, "audit: record too large, not written\n");
        return -1;
    }

    /* Write-all loop: a single write() may be partial or interrupted. */
    {
        size_t done = 0;
        while (done < (size_t)n) {
            w = write(audit->fd, buf + done, (size_t)n - done);
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) {
                axiom_log(LOG_ERROR, "audit: write failed: %s\n", strerror(errno));
                return -1;
            }
            done += (size_t)w;
        }
    }

    /* Persist the record before answering: an uncommitted write could be lost
     * to a power cut or crash, silently truncating the trail. fdatasync(2)
     * flushes file data only (no metadata churn), keeping the hot path cheap. */
    {
        int sr;
        do { sr = fdatasync(audit->fd); } while (sr < 0 && errno == EINTR);
        if (sr != 0) {
            axiom_log(LOG_ERROR, "audit: fdatasync failed: %s\n", strerror(errno));
            return -1;
        }
    }

    /* Advance the chain: the anchor for the NEXT record is the digest of this
     * record's JSON line, excluding the trailing newline. A verifier computes
     * the identical value, so any tampering with this line is detectable. */
    axiom_blake2b_init(&ctx);
    if (audit->needs_newline) {
        /* buf is "\n<json>\n": the record line is <json> only. */
        axiom_blake2b_update(&ctx, buf + 1, (size_t)n - 2);
        audit->needs_newline = 0;
    } else {
        axiom_blake2b_update(&ctx, buf, (size_t)n - 1);
    }
    axiom_blake2b_final(&ctx, digest);
    axiom_hex_encode(digest, AXIOM_BLAKE2B_OUT_LEN, audit->prev_hash_hex);
    return 0;
}

int axiom_audit_close(axiom_audit *audit)
{
    if (!audit) return 0;
    if (audit->fd >= 0) close(audit->fd);
    free(audit->path);
    free(audit);
    return 0;
}

void axiom_audit_timestamp(char *buf, size_t size, long long ns) {
    struct tm tm;
    time_t sec = (time_t)(ns / 1000000000LL);
    localtime_r(&sec, &tm);
    strftime(buf, size, "%Y-%m-%dT%H:%M:%S%z", &tm);
}
