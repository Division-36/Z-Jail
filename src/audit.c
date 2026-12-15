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

/* Read the last complete line of an existing audit file and record its
 * BLAKE2b-256 hex digest as prev_hash. This anchors the hash chain to the
 * current tail so the next record we append commits to it. Any failure (no
 * file, empty file, unreadable) leaves the genesis (all-zero) anchor in place. */
/* The caller holds an exclusive flock on fd (see axiom_audit_open), so the
   tail read here and the subsequent append are atomic w.r.t. other writers:
   two concurrent processes cannot both anchor to the same predecessor. */
static void audit_load_prev_hash(axiom_audit *audit, int fd)
{
    static uint8_t buf[65536];
    axiom_blake2b_ctx ctx;
    uint8_t digest[AXIOM_BLAKE2B_OUT_LEN];
    off_t size, want;
    ssize_t rd;
    size_t start, end;

    memcpy(audit->prev_hash_hex, AXIOM_GENESIS_HASH, sizeof(AXIOM_GENESIS_HASH));

    size = lseek(fd, 0, SEEK_END);
    if (size <= 0) return;

    want = (size < (off_t)sizeof(buf)) ? size : (off_t)sizeof(buf);
    rd = 0;
    while (rd < want) {
        ssize_t r = pread(fd, buf + rd, (size_t)(want - rd), size - want + rd);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        rd += r;
    }
    /* A tail not terminated by '\n' is a partial record: flag it so the
       next append terminates that line instead of merging into it. */
    if (rd > 0 && buf[rd-1] != '\n') audit->needs_newline = 1;
    if (rd <= 0) return;

    end = (size_t)rd;
    while (end > 0 && (buf[end-1] == '\n' || buf[end-1] == '\r')) end--;
    if (end == 0) return;
    start = end;
    while (start > 0 && buf[start-1] != '\n') start--;

    axiom_blake2b_init(&ctx);
    axiom_blake2b_update(&ctx, buf + start, end - start);
    axiom_blake2b_final(&ctx, digest);
    axiom_hex_encode(digest, AXIOM_BLAKE2B_OUT_LEN, audit->prev_hash_hex);
}

static int audit_open_fd(const char *path)
{
    int fd;
#ifdef AXIOM_USE_OPENAT2
    struct open_how how;
    memset(&how, 0, sizeof(how));
    how.flags   = (uint64_t)(O_RDWR|O_CREAT|O_APPEND|O_CLOEXEC);
    how.mode    = 0600;
    how.resolve = RESOLVE_NO_SYMLINKS;
    fd = (int)syscall(SYS_openat2, AT_FDCWD, path, &how, sizeof(how));
    if (fd >= 0) return fd;
    if (errno != ENOSYS && errno != EINVAL && errno != EPERM)
        return -1;
    /* Kernel/seccomp does not support openat2: fall back below. NOTE the
       fallback only guards the final component (O_NOFOLLOW), unlike
       RESOLVE_NO_SYMLINKS which rejects symlinks in every component. */
    axiom_log(LOG_WARN, "audit: openat2 unavailable, falling back to O_NOFOLLOW for %s\n", path);
#endif
    fd = open(path, O_RDWR|O_CREAT|O_APPEND|O_NOFOLLOW|O_CLOEXEC, 0600);
    return fd;
}

/* Make the audit file append-only at the filesystem level (ext4/xfs/btrfs).
 * Once set, even the owner cannot truncate or overwrite existing bytes; only a
 * process holding CAP_LINUX_IMMUTABLE can clear the flag. This is best-effort:
 * on filesystems without flag support, or without the capability, it degrades
 * gracefully so auditing still works (without the tamper resistance).
 * Returns 1 if the flag is actually set on the inode, 0 otherwise. */
static int audit_set_append_only(int fd)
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
            "audit file", strerror(errno));
        return 0;
    }
    return 1;
}

axiom_audit *axiom_audit_open(const char *path)
{
    axiom_audit *audit;
    const char *slash;

    audit = calloc(1, sizeof(*audit));
    if (!audit) return NULL;

    audit->path = strdup(path);
    if (!audit->path) { free(audit); return NULL; }

    slash = strrchr(path, '/');
    if (slash) {
        /* Create every parent component (e.g. build/ then build/audits/)
           so auditing also works from a fresh working directory. */
        char *dir = strndup(path, (size_t)(slash - path));
        if (dir) {
            char *p;
            for (p = dir; *p; p++) {
                if (*p == '/' && p != dir) {
                    *p = '\0';
                    if (mkdir(dir, 0700) < 0 && errno != EEXIST) { /* log below via open */ }
                    *p = '/';
                }
            }
            if (mkdir(dir, 0700) < 0 && errno != EEXIST)
                axiom_log(LOG_WARN, "audit: cannot create directory %s: %s\n", dir, strerror(errno));
            free(dir);
        }
    }

    audit->fd = audit_open_fd(path);
    if (audit->fd < 0) {
        axiom_log(LOG_ERROR, "audit: cannot open %s: %s\n", path, strerror(errno));
        free(audit->path); free(audit); return NULL;
    }

    /* Serialize writers for the handle's whole lifetime (released on
       close): load-then-append must be atomic or concurrent runs with
       the same basename would fork the hash chain. */
    if (flock(audit->fd, LOCK_EX) < 0) {
        axiom_log(LOG_ERROR, "audit: cannot lock %s: %s\n", path, strerror(errno));
        close(audit->fd);
        free(audit->path); free(audit); return NULL;
    }
    audit_load_prev_hash(audit, audit->fd);

    fchmod(audit->fd, 0600);
    audit->append_only = audit_set_append_only(audit->fd);
    audit->start_time = time(NULL);
    return audit;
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
