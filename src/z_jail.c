#include "z_jail.h"
#include <sys/file.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/wait.h>
#ifndef RESOLVE_NO_MAGICLINKS
#define RESOLVE_NO_MAGICLINKS 0x02
#endif
#ifndef RESOLVE_IN_ROOT
#define RESOLVE_IN_ROOT 0x10
#endif
struct zj_open_how { uint64_t flags, mode, resolve; };
extern char **environ;
#define CHILD_STACK_SIZE (1024*1024)

static const char help_text[] =
    "Usage: z_jail --root=<dir> [options] -- <program> [args...]\n"
    "\n"
    "Options:\n"
    "  --root=<dir>          sandbox root filesystem (required; space form accepted)\n"
    "  --seccomp-enforce     enable the static seccomp whitelist (whitelist-v1)\n"
    "  --dynamic             enable the dynamic-v1 profile for dynamically\n"
    "                        linked targets (implies seccomp; stage libs with\n"
    "                        scripts/stage-dynamic.sh)\n"
    "  --profile=auto        enforce the profile matching the target (dynamic\n"
    "                        if it carries a PT_INTERP segment, otherwise static)\n"
    "  --timeout-sec=<s>     CPU time limit in seconds (1-3600, default 30)\n"
    "  --as-mb=<mb>          address-space limit in MiB (16-8192, default 256)\n"
    "  --self-hash=<hex>     verify z_jail itself by BLAKE2b-256 (64 hex chars)\n"
    "  --audit-anchor=<cmd>  run <cmd> <tip-hash> <audit-path> after each\n"
    "                        synced audit record (external trust anchor)\n"
    "  --quiet               suppress audit record output\n"
    "  --no-audit            disable audit file creation entirely\n"
    "  --verbose             enable debug logging\n"
    "  --version             show build ID and exit\n"
    "  --help                show this help and exit\n"
    "\n"
    "Notes:\n"
    "  With --seccomp-enforce and a dynamically linked target, z_jail refuses\n"
    "  before launch and suggests --dynamic. Parent SIGINT/SIGTERM/SIGHUP are\n"
    "  forwarded to the guest (2 s grace, then SIGKILL); an enabled audit\n"
    "  record that cannot be written exits 1.\n";

static int parse_bounded(const char *s,unsigned long long lo,unsigned long long hi,unsigned long long *out){
    char *end=NULL; unsigned long long v;
    if(!s||!*s)return -1;
    errno=0; v=strtoull(s,&end,10);
    if(errno||end==s||*end!='\0'||v<lo||v>hi)return -1;
    *out=v; return 0;
}

#ifndef SYS_execveat
#define SYS_execveat 322   /* x86_64 */
#endif
#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif

/* The anchor command runs from the privileged parent after each synced
   audit record, receiving the chain tip (digest of the record just
   written) as argv[1]. It must be an absolute path to a regular file
   owned by the effective uid and not group/world writable. The path is
   resolved ONCE here, with O_PATH|O_NOFOLLOW, and the resulting fd is
   what gets executed later (execveat AT_EMPTY_PATH): validating a path
   and exec'ing it after the guest lifetime would be a check-then-exec
   race a less-privileged principal could win by renaming a substitute
   over the validated path. The fd pins the inode, so the executed file
   is exactly the validated one. */
static int open_anchor(const char *cmd){
    struct stat st;
    int fd;
    if(!cmd||cmd[0]!='/')return -1;
    fd=open(cmd,O_PATH|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0)return -1;
    if(fstat(fd,&st)<0||!S_ISREG(st.st_mode)||st.st_uid!=geteuid()||(st.st_mode&0022)||!(st.st_mode&0111)){
        close(fd); return -1;
    }
    return fd;
}

/* Run the anchor (no shell) and wait for it. Returns 0 only on clean
   exit 0. The audit fd is O_CLOEXEC, so the helper cannot inherit it
   across execve. */
static int run_audit_anchor(int anchor_fd,const char *cmd,const char *tip_hex,const char *path){
    pid_t pid=fork(); int st;
    if(pid<0)return -1;
    if(pid==0){
        char *cargv[4];
        char procpath[64];
        signal(SIGXFSZ,SIG_DFL);
        cargv[0]=(char*)cmd; cargv[1]=(char*)tip_hex; cargv[2]=(char*)path; cargv[3]=NULL;
        /* execveat on the pinned fd handles ELF directly; the kernel
           cannot exec a #! script through AT_EMPTY_PATH (binfmt_script
           needs a pathname), so fall back to the magic link, which
           still resolves through OUR fd -- same inode, no path race. */
        syscall(SYS_execveat, anchor_fd, "", cargv, environ, AT_EMPTY_PATH);
        if(errno==ENOENT||errno==EINVAL){
            /* The #! interpreter must still read the fd after exec, so
               duplicate it without CLOEXEC just for this path. */
            int efd=fcntl(anchor_fd,F_DUPFD,3);
            if(efd>=0){
                snprintf(procpath,sizeof(procpath),"/proc/self/fd/%d",efd);
                execve(procpath,cargv,environ);
                close(efd);
            }
        }
        _exit(127);
    }
    while(waitpid(pid,&st,0)<0){ if(errno!=EINTR)return -1; }
    return (WIFEXITED(st)&&WEXITSTATUS(st)==0)?0:-1;
}

static int parse_args(int argc,char**argv,sandbox_config*cfg,char**self_hash_hex,int *quiet,int *no_audit)
{
    int i,cmd_start=-1; *self_hash_hex=NULL; *quiet=0; *no_audit=0;
    cfg->root_path=NULL;cfg->seccomp_enforce=0;cfg->seccomp_dynamic=0;cfg->seccomp_auto=0;cfg->timeout_sec=30;cfg->as_limit=256ULL*1024*1024;cfg->sigchld_ign=0;cfg->parent_host_pid=0;cfg->anchor_cmd=NULL;cfg->parent_pidfd=-1;cfg->parent_pipe_rd=-1;
    for(i=1;i<argc;i++){
        if(strcmp(argv[i],"--")==0){cmd_start=i+1;break;}
        if(strncmp(argv[i],"--root=",7)==0){
            if(argv[i][7]=='\0'){fprintf(stderr,"--root requires a non-empty value\n");return -1;}
            cfg->root_path=argv[i]+7;
        }
        else if(strcmp(argv[i],"--root")==0){
            if(i+1>=argc){fprintf(stderr,"--root requires a value\n");return -1;}
            cfg->root_path=argv[++i];
        }
        else if(strcmp(argv[i],"--seccomp-enforce")==0)cfg->seccomp_enforce=1;
        else if(strcmp(argv[i],"--dynamic")==0){cfg->seccomp_dynamic=1;cfg->seccomp_enforce=1;}
        else if(strncmp(argv[i],"--profile=",10)==0){
            if(strcmp(argv[i]+10,"auto")!=0){fprintf(stderr,"--profile: invalid value (only 'auto' is supported)\n");return -1;}
            cfg->seccomp_auto=1;
        }
        else if(strcmp(argv[i],"--profile")==0){
            if(i+1>=argc||strcmp(argv[++i],"auto")!=0){fprintf(stderr,"--profile: invalid value (only 'auto' is supported)\n");return -1;}
            cfg->seccomp_auto=1;
        }
        else if(strncmp(argv[i],"--self-hash=",12)==0){
            if(argv[i][12]=='\0'){fprintf(stderr,"--self-hash requires a non-empty value\n");return -1;}
            *self_hash_hex=argv[i]+12;
        }
        else if(strcmp(argv[i],"--self-hash")==0){
            if(i+1>=argc){fprintf(stderr,"--self-hash requires a value\n");return -1;}
            *self_hash_hex=argv[++i];
        }
        else if(strncmp(argv[i],"--timeout-sec=",14)==0){
            unsigned long long v;
            if(parse_bounded(argv[i]+14,1,3600,&v)<0){fprintf(stderr,"--timeout-sec: invalid value (want 1..3600)\n");return -1;}
            cfg->timeout_sec=(int)v;
        }
        else if(strcmp(argv[i],"--timeout-sec")==0){
            unsigned long long v;
            if(i+1>=argc||parse_bounded(argv[++i],1,3600,&v)<0){fprintf(stderr,"--timeout-sec: invalid value (want 1..3600)\n");return -1;}
            cfg->timeout_sec=(int)v;
        }
        else if(strncmp(argv[i],"--as-mb=",8)==0){
            unsigned long long v;
            if(parse_bounded(argv[i]+8,16,8192,&v)<0){fprintf(stderr,"--as-mb: invalid value (want 16..8192)\n");return -1;}
            cfg->as_limit=v*1024ULL*1024ULL;
        }
        else if(strcmp(argv[i],"--as-mb")==0){
            unsigned long long v;
            if(i+1>=argc||parse_bounded(argv[++i],16,8192,&v)<0){fprintf(stderr,"--as-mb: invalid value (want 16..8192)\n");return -1;}
            cfg->as_limit=v*1024ULL*1024ULL;
        }
        else if(strncmp(argv[i],"--audit-anchor=",15)==0){
            if(argv[i][15]=='\0'){fprintf(stderr,"--audit-anchor requires a non-empty value\n");return -1;}
            cfg->anchor_cmd=argv[i]+15;
        }
        else if(strcmp(argv[i],"--audit-anchor")==0){
            if(i+1>=argc){fprintf(stderr,"--audit-anchor requires a value\n");return -1;}
            cfg->anchor_cmd=argv[++i];
        }
        else if(strcmp(argv[i],"--quiet")==0)*quiet=1;
        else if(strcmp(argv[i],"--no-audit")==0)*no_audit=1;
        else if(strcmp(argv[i],"--verbose")==0)axiom_log_level=LOG_DEBUG;
        else if(strcmp(argv[i],"--help")==0){fputs(help_text,stdout);exit(0);}
        else if(strcmp(argv[i],"--version")==0){printf("%s\n",ZJAIL_BUILD_ID);exit(0);}
        else if(argv[i][0]=='-'){fprintf(stderr,"unknown: %s\n",argv[i]);return -1;}
        else{cmd_start=i;break;}
    }
    if(cmd_start<0||cmd_start>=argc){fprintf(stderr,"Usage: z_jail --root=<dir> [--dynamic] -- <program> [args...]\n");return -1;}
    if(!cfg->root_path||cfg->root_path[0]=='\0'){fprintf(stderr,"z_jail: --root=<dir> is required\n");return -1;}
    cfg->exec_path=argv[cmd_start];cfg->exec_argv=argv+cmd_start;cfg->exec_envp=environ;
    return 0;
}
static const char*verdict_str(axiom_verdict v){
    switch(v){
        case AXIOM_VERDICT_DETERMINISTIC:return"DETERMINISTIC";
        case AXIOM_VERDICT_REJECT:return"REJECT";
        case AXIOM_VERDICT_UNCERTAIN:return"UNCERTAIN";
        default:return"UNKNOWN";
    }
}
static int do_self_hash(const char *hex){
    uint8_t expected[32],actual[32];
    if(!hex)return 0;
    if(strlen(hex)!=64){fprintf(stderr,"bad hex: expected 64 hex chars\n");return -1;}
    if(axiom_hex_decode(hex,expected,32)<0){fprintf(stderr,"bad hex\n");return -1;}
    if(axiom_blake2b_file("/proc/self/exe",actual)<0){fprintf(stderr,"no hash\n");return -1;}
    if(memcmp(expected,actual,32)!=0){fprintf(stderr,"SELF-HASH MISMATCH\n");return -2;}
    axiom_log(LOG_INFO,"self-hash: OK\n");
    return 0;
}
/* JSON string escaping for values interpolated into the audit record
   (executable/root paths are operator-controlled). Valid UTF-8 passes
   through byte-identical; anything unrepresentable is refused by the
   caller before launch (see pre-clone validation in main). */
/* Returns 0 when the full input is represented in out, -1 when it cannot
   be represented faithfully (invalid UTF-8, or the escaped form would not
   fit). Valid multi-byte UTF-8 sequences are copied byte-identical;
   control bytes become \\u00XX. Never emits a partial escape. */
static int json_escape(const char *in,char *out,size_t outsz){
    size_t o=0; const unsigned char *p=(const unsigned char *)in;
    if(outsz==0)return -1;
    while(*p){
        unsigned char c=*p;
        char esc[8]; size_t el;
        if(c=='"'||c=='\\'||c=='\n'||c=='\r'||c=='\t'){
            esc[0]='\\';
            esc[1]= c=='"'?'"' : c=='\\'?'\\' : c=='\n'?'n' : c=='\r'?'r' : 't';
            el=2; p++;
        } else if(c<0x20){
            snprintf(esc,sizeof(esc),"\\u%04x",c);
            el=6; p++;
        } else if(c<0x80){
            esc[0]=(char)c; el=1; p++;
        } else {
            size_t seqlen, k; unsigned int cp;
            if(c>=0xC2&&c<=0xDF){seqlen=2;cp=c&0x1F;}
            else if(c>=0xE0&&c<=0xEF){seqlen=3;cp=c&0x0F;}
            else if(c>=0xF0&&c<=0xF4){seqlen=4;cp=c&0x07;}
            else return -1;
            for(k=1;k<seqlen;k++){
                if((p[k]&0xC0)!=0x80)return -1;
                cp=(cp<<6)|(p[k]&0x3F);
            }
            if(cp<(seqlen==2?0x80U:seqlen==3?0x800U:0x10000U))return -1;
            if(cp>=0xD800&&cp<=0xDFFF)return -1;
            if(cp>0x10FFFF)return -1;
            memcpy(esc,p,seqlen); el=seqlen; p+=seqlen;
        }
        if(o+el>=outsz)return -1;
        memcpy(out+o,esc,el); o+=el;
    }
    out[o]='\0';
    return 0;
}
static volatile sig_atomic_t g_pending_sig=0;
static volatile sig_atomic_t g_sig_count=0;
static void parent_signal_handler(int sig){
    if(!g_pending_sig)g_pending_sig=sig;
    g_sig_count++;
}

static int make_pivot_name(char *out,size_t outsz){
    uint32_t rnd[2];
    if(getrandom(rnd,sizeof(rnd),0)!=sizeof(rnd))return -1;
    if(snprintf(out,outsz,".pivot_old.%ld.%08x%08x",(long)getpid(),rnd[0],rnd[1])>=(int)outsz)return -1;
    return 0;
}

/* Pre-5.6 fallback: a sacrificial clone performs the same pivot and
   hashes the target by fd; its CPU is charged here, never to the guest. */
static void fingerprint_via_hasher_clone(sandbox_config *cfg,char file_hash_hex[65]){
    int pfd[2]; pid_t pid; char frame[33]; ssize_t got=0; sandbox_config hcfg; void *stack;
    snprintf(file_hash_hex,65,"unavailable");
    if(pipe2(pfd,O_CLOEXEC)<0)return;
    hcfg=*cfg;
    if(make_pivot_name(hcfg.pivot_old_name,sizeof(hcfg.pivot_old_name))<0){close(pfd[0]);close(pfd[1]);return;}
    hcfg.report_fd=pfd[1];
    stack=malloc(CHILD_STACK_SIZE);
    if(!stack){close(pfd[0]);close(pfd[1]);return;}
    pid=clone(hash_run,(char*)stack+CHILD_STACK_SIZE,
        CLONE_NEWNS|CLONE_NEWPID|CLONE_NEWNET|CLONE_NEWIPC|CLONE_NEWUTS|SIGCHLD,&hcfg);
    if(pid<0){free(stack);close(pfd[0]);close(pfd[1]);return;}
    close(pfd[1]);
    while(got<33){
        ssize_t r=read(pfd[0],frame+got,33-(size_t)got);
        if(r<0&&errno==EINTR)continue;
        if(r<=0)break;
        got+=r;
    }
    close(pfd[0]);
    {int st;while(waitpid(pid,&st,0)<0&&errno==EINTR)continue;}
    free(stack);
    if(got==33&&frame[0]=='H')axiom_hex_encode((uint8_t*)frame+1,32,file_hash_hex);
}

static int read_at_exact(int fd,void *buf,size_t len,off_t off){
    size_t done=0;
    while(done<len){
        ssize_t r=pread(fd,(unsigned char*)buf+done,len-done,off+(off_t)done);
        if(r<0&&errno==EINTR)continue;
        if(r<=0)return -1;
        done+=(size_t)r;
    }
    return 0;
}

/* 1 when the jail-resolved target carries a PT_INTERP segment, else 0
   (any unreadable/malformed/non-64-bit-LE input counts as not dynamic,
   so detection can only ever add a hint or select the dynamic profile
   for a target that really declares an interpreter). */
static int target_is_dynamic(sandbox_config *cfg){
    unsigned char eh[64]; int rootfd, fd, ret=0;
    const char *ep=cfg->exec_path; while(*ep=='/')ep++;
    rootfd=open(cfg->root_path,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    if(rootfd<0)return 0;
#ifdef SYS_openat2
    {struct zj_open_how how;
     memset(&how,0,sizeof(how));
     how.flags=O_RDONLY|O_CLOEXEC|O_NONBLOCK;
     how.resolve=RESOLVE_IN_ROOT|RESOLVE_NO_MAGICLINKS;
     fd=(int)syscall(SYS_openat2,rootfd,ep,&how,sizeof(how));}
#else
    fd=-1;
#endif
    close(rootfd);
    if(fd<0)return 0;
    if(read_at_exact(fd,eh,sizeof(eh),0)==0
       &&eh[0]==0x7f&&eh[1]=='E'&&eh[2]=='L'&&eh[3]=='F'&&eh[4]==2&&eh[5]==1){
        uint64_t phoff; uint16_t phentsize, phnum, i;
        memcpy(&phoff,eh+32,8);
        memcpy(&phentsize,eh+54,2);
        memcpy(&phnum,eh+56,2);
        if(phoff>0&&phentsize>=32&&phnum>0&&phnum<=1024){
            for(i=0;i<phnum;i++){
                unsigned char ph[56]; uint32_t ptype;
                if(read_at_exact(fd,ph,sizeof(ph),phoff+(off_t)i*phentsize)<0)break;
                memcpy(&ptype,ph,4);
                if(ptype==3){ret=1;break;}
            }
        }
    }
    close(fd);
    return ret;
}

int main(int argc,char**argv){
    sandbox_config cfg;char*self_hash_hex=NULL;axiom_audit*audit=NULL;
    int pipe_fds[2];int pdeath_pipe[2]={-1,-1};int anchor_fd=-1;pid_t child_pid;int status;long long start_ns,end_ns;
    void*child_stack;axiom_verdict verdict;char audit_json[32768];
    uint8_t file_hash[32];char file_hash_hex[65];char audit_path[4096];
    char exec_json[8192];char root_json[8192];int audit_len=-1;int audit_failed=0;int status_valid=0;
    const char*exe_name;int quiet;int no_audit;
    if(parse_args(argc,argv,&cfg,&self_hash_hex,&quiet,&no_audit)<0)return 1;
    cfg.parent_host_pid=getpid();
    if(cfg.anchor_cmd){
        if(no_audit){fprintf(stderr,"z_jail: --audit-anchor requires auditing (remove --no-audit)\n");return 1;}
        if(quiet){fprintf(stderr,"z_jail: --audit-anchor conflicts with --quiet (no record would be written or anchored)\n");return 1;}
        anchor_fd=open_anchor(cfg.anchor_cmd);
        if(anchor_fd<0){fprintf(stderr,"z_jail: --audit-anchor: need an absolute path to a root-owned, non-group/world-writable regular executable (symlinks refused)\n");return 1;}
    }
    if(json_escape(cfg.exec_path,exec_json,sizeof(exec_json))<0
       ||json_escape(cfg.root_path,root_json,sizeof(root_json))<0){
        fprintf(stderr,"z_jail: executable/root path cannot be represented in the audit record\n");return 1;}
    if(strlen(exec_json)+strlen(root_json)+512>=sizeof(audit_json)){
        fprintf(stderr,"z_jail: executable/root path too long for audit record\n");return 1;}
    /* Profile selection: --profile=auto is an explicit operator opt-in to
       PT_INTERP-based selection. With only the static profile selected, a
       dynamic target is refused here with a hint instead of dying inside
       the loader. No flag at all keeps today's unfiltered behavior. */
    if(cfg.seccomp_auto&&!cfg.seccomp_dynamic){
        if(target_is_dynamic(&cfg))cfg.seccomp_dynamic=1;
        cfg.seccomp_enforce=1;
    } else if(cfg.seccomp_enforce&&!cfg.seccomp_dynamic){
        if(target_is_dynamic(&cfg)){
            fprintf(stderr,"z_jail: target is dynamically linked; use --dynamic (or --profile=auto) to run it under the dynamic profile\n");
            return 1;
        }
    }
    if(!cfg.seccomp_enforce)
        fprintf(stderr,"z_jail: warning: seccomp syscall filtering is OFF; only the parent-death guard is active (add --seccomp-enforce, --dynamic or --profile=auto for the full whitelist)\n");
    {int r=do_self_hash(self_hash_hex);if(r<0){return r==-2?3:2;}}
    /* Fingerprint the target as the guest resolves it (jail semantics),
       computed by the parent before clone, and only when a consumer
       exists (the audit record, or the verbose debug line). */
    {const int fingerprint_consumed=(!no_audit&&!quiet)||axiom_log_level>=LOG_DEBUG;
     snprintf(file_hash_hex,sizeof(file_hash_hex),"unavailable");
     if(fingerprint_consumed){
        const char *ep=cfg.exec_path;while(*ep=='/')ep++;
        int rootfd=open(cfg.root_path,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
        if(rootfd>=0){
#ifdef SYS_openat2
            struct zj_open_how how;
            int fd;
            memset(&how,0,sizeof(how));
            how.flags=O_RDONLY|O_CLOEXEC|O_NONBLOCK;
            how.resolve=RESOLVE_IN_ROOT|RESOLVE_NO_MAGICLINKS;
            fd=(int)syscall(SYS_openat2,rootfd,ep,&how,sizeof(how));
            if(fd>=0){struct stat st;
                if(fstat(fd,&st)==0&&S_ISREG(st.st_mode)&&axiom_blake2b_fd(fd,file_hash)==0)
                    axiom_hex_encode(file_hash,32,file_hash_hex);
                close(fd);
            } else if(errno==ENOSYS||errno==EINVAL||errno==EPERM){
                fingerprint_via_hasher_clone(&cfg,file_hash_hex);
            }
#else
            fingerprint_via_hasher_clone(&cfg,file_hash_hex);
#endif
            close(rootfd);
        }
     }}
    exe_name=strrchr(cfg.exec_path,'/');exe_name=exe_name?exe_name+1:cfg.exec_path;
    if(snprintf(audit_path,sizeof(audit_path),"build/audits/%s.audit.json",exe_name)>=(int)sizeof(audit_path)){
        fprintf(stderr,"z_jail: audit path too long\n");return 1;}
    audit=no_audit?NULL:axiom_audit_open(audit_path);
    if(!no_audit&&!audit){fprintf(stderr,"z_jail: cannot open audit log %s (use --no-audit to disable auditing)\n",audit_path);return 1;}
    /* Narrow the audit lock to the append critical section: the guest
       runs without it; load+format+write+sync re-acquire it below. */
    if(audit){int u;
        while((u=flock(audit->fd,LOCK_UN))<0&&errno==EINTR)continue;
        if(u<0){axiom_log(LOG_ERROR,"parent: audit unlock failed\n");axiom_audit_close(audit);return 1;}}
    axiom_log(LOG_DEBUG,"parent: audit=%s fingerprint=%s\n",audit?audit_path:"(disabled)",file_hash_hex);
    /* Unique pivot_old name per run (host pid + kernel randomness,
       generated pre-clone: getpid() inside the child would be 1). */
    if(make_pivot_name(cfg.pivot_old_name,sizeof(cfg.pivot_old_name))<0){fprintf(stderr,"z_jail: getrandom failed\n");return 1;}
    if(pipe2(pipe_fds,O_CLOEXEC)<0){perror("pipe2");return 1;}
    /* Parent-liveness pipe for the child's post-re-arm recheck: the parent
       keeps the write end until exit (exit_files publishes POLLHUP before
       the kernel consumes pdeath_signal); the child keeps only the read
       end. */
    if(pipe2(pdeath_pipe,O_CLOEXEC)<0){perror("pipe2");return 1;}
    cfg.parent_pipe_rd=pdeath_pipe[0];
    cfg.report_fd=pipe_fds[1];
    /* Open a pidfd on ourselves for the child to poll after it re-arms
       PDEATHSIG following the credential drop (see child_run). The
       child inherits its own copy across clone; ours is closed right
       after the clone succeeds. */
#ifdef SYS_pidfd_open
    cfg.parent_pidfd=(int)syscall(SYS_pidfd_open,(long)getpid(),0);
#else
    cfg.parent_pidfd=-1;
#endif
    if(cfg.parent_pidfd<0)axiom_log(LOG_WARN,"parent: pidfd unavailable; parent-death recheck after credential drop disabled\n");
    child_stack=malloc(CHILD_STACK_SIZE);if(!child_stack){perror("malloc");return 1;}
    /* Block operator signals before clone (delivered post-clone to the
       parent handlers below), and reset SIGCHLD to SIG_DFL in the parent
       so an invoker's SIG_IGN cannot auto-reap the guest. The child
       restores both from cfg before exec. */
    {sigset_t set;struct sigaction old,dfl;
     sigemptyset(&set);sigaddset(&set,SIGINT);sigaddset(&set,SIGTERM);sigaddset(&set,SIGHUP);
     sigprocmask(SIG_BLOCK,&set,&cfg.pre_clone_mask);
     memset(&old,0,sizeof(old));
     if(sigaction(SIGCHLD,NULL,&old)==0)cfg.sigchld_ign=(old.sa_handler==SIG_IGN);
     memset(&dfl,0,sizeof(dfl));dfl.sa_handler=SIG_DFL;sigemptyset(&dfl.sa_mask);dfl.sa_flags=0;
     sigaction(SIGCHLD,&dfl,NULL);}
    start_ns=axiom_epoch_ns();
    child_pid=clone(child_run,(char*)child_stack+CHILD_STACK_SIZE,
        CLONE_NEWNS|CLONE_NEWPID|CLONE_NEWNET|CLONE_NEWIPC|CLONE_NEWUTS|SIGCHLD,&cfg);
    if(child_pid<0){fprintf(stderr,"z_jail: namespace creation (clone) failed: %s (try running as root, or your kernel may lack CONFIG_*_NS)\n",strerror(errno));close(pipe_fds[0]);close(pipe_fds[1]);if(cfg.parent_pidfd>=0)close(cfg.parent_pidfd);close(pdeath_pipe[0]);close(pdeath_pipe[1]);free(child_stack);return 125;}
    if(cfg.parent_pidfd>=0){close(cfg.parent_pidfd);cfg.parent_pidfd=-1;}
    close(pdeath_pipe[0]);pdeath_pipe[0]=-1; /* parent's copy; the write end stays open until exit */
    /* Handlers and the SIGXFSZ ignore live only in the parent, installed
       post-clone; restoring the invoker mask delivers any pre-clone
       pending signal to them. The child never executes this code. */
    {struct sigaction sa;memset(&sa,0,sizeof(sa));sa.sa_handler=parent_signal_handler;sigemptyset(&sa.sa_mask);sa.sa_flags=0;
     sigaction(SIGINT,&sa,NULL);sigaction(SIGTERM,&sa,NULL);sigaction(SIGHUP,&sa,NULL);
     signal(SIGXFSZ,SIG_IGN);
     sigprocmask(SIG_SETMASK,&cfg.pre_clone_mask,NULL);}
    close(pipe_fds[1]);cfg.report_fd=-1;
    {char ready=0;
     for(;;){
        if(g_pending_sig)break;
        {ssize_t r=read(pipe_fds[0],&ready,1);
         if(r>=0)break;
         if(errno!=EINTR)break;}
     }}
    {int forwarded=0;int escalated=0;long long deadline_ms=0;
     status=0;
     for(;;){
        long long now_ms=axiom_epoch_ns()/1000000LL;
        if(g_pending_sig&&!forwarded){kill(child_pid,(int)g_pending_sig);forwarded=1;deadline_ms=now_ms+2000;}
        if(!g_pending_sig){
            pid_t r;
            do{r=waitpid(child_pid,&status,0);}while(r<0&&errno==EINTR&&!g_pending_sig);
            if(r==child_pid){status_valid=1;break;}
            if(r<0&&errno==EINTR)continue;
            break;
        }
        {pid_t r=waitpid(child_pid,&status,WNOHANG);
         if(r==child_pid){status_valid=1;break;}
         if(r<0&&errno==ECHILD)break;
         if(r<0&&errno!=EINTR)break;
         if(!escalated&&(g_sig_count>=2||now_ms>=deadline_ms)){kill(child_pid,SIGKILL);escalated=1;}
         {struct timespec ts;ts.tv_sec=0;ts.tv_nsec=10000000;nanosleep(&ts,NULL);}}
     }
     close(pipe_fds[0]);
     free(child_stack);end_ns=axiom_epoch_ns();
     if(!status_valid)verdict=AXIOM_VERDICT_UNCERTAIN;
     else if(g_pending_sig)verdict=AXIOM_VERDICT_REJECT;
     else verdict=(WIFEXITED(status)&&WEXITSTATUS(status)==0)?AXIOM_VERDICT_DETERMINISTIC:AXIOM_VERDICT_REJECT;
     }
    int audit_exit_code=status_valid?(WIFEXITED(status)?WEXITSTATUS(status):-WTERMSIG(status)):-1;
    if(audit&&!quiet){
        int l;
        while((l=flock(audit->fd,LOCK_EX))<0&&errno==EINTR)continue;
        if(l<0||axiom_audit_reload_locked(audit)<0){axiom_log(LOG_ERROR,"parent: audit relock/reload failed\n");audit_failed=1;}
    }
    const char*prev_hash=audit?audit->prev_hash_hex:
        "0000000000000000000000000000000000000000000000000000000000000000";
    {const char *filter_name=!cfg.seccomp_enforce?"guard-v1":(cfg.seccomp_dynamic?"dynamic-v1":"whitelist-v1");
     int wl_size=!cfg.seccomp_enforce?0:(cfg.seccomp_dynamic?axiom_whitelist_dynamic_size:axiom_whitelist_size);
     int arg_size=!cfg.seccomp_enforce?0:(cfg.seccomp_dynamic?axiom_dynamic_arg_rules_size:axiom_arg_rules_size);
    audit_len=snprintf(audit_json,sizeof(audit_json),
        "{\"schema\":\"z-jail.audit/v1\",\"build_id\":\""ZJAIL_BUILD_ID"\""
        ",\"timestamp\":%lld,\"duration_ns\":%lld"
        ",\"executable\":\"%s\",\"verdict\":\"%s\",\"exit_code\":%d"
        ",\"sandbox\":{\"seccomp_filter\":\"%s\""
        ",\"seccomp_whitelist_size\":%d,\"seccomp_arg_rules_size\":%d"
        ",\"timeout_sec\":%d,\"as_limit_mb\":%llu"
        ",\"namespaces\":[\"mount\",\"pid\",\"net\",\"ipc\",\"uts\"]"
        ",\"pivot_root\":\"%s\",\"no_new_privs\":true,\"capabilities_dropped\":true"
        "},\"content_fingerprint\":\"%s\",\"append_only\":%s,\"prev_hash\":\"%s\"}"
        ,(long long)time(NULL),end_ns-start_ns,exec_json,verdict_str(verdict)
        ,audit_exit_code
        ,filter_name,wl_size,arg_size,cfg.timeout_sec,cfg.as_limit/(1024ULL*1024ULL),root_json,file_hash_hex
        ,(audit && audit->append_only) ? "true" : "false",prev_hash);}
    if(audit_len<0||audit_len>=(int)sizeof(audit_json)){axiom_log(LOG_ERROR,"audit: record too large, not written\n");audit_failed=1;}
    else if(!audit_failed&&!quiet&&audit){
        if(axiom_audit_write(audit,"sessions",audit_json)<0){axiom_log(LOG_ERROR,"parent: audit write failed\n");audit_failed=1;}
        /* External anchor: hand the tip just committed (prev_hash now
           holds this record's digest) to the operator's command while
           still holding the audit flock, so anchored tips are observed
           in chain order. A failed anchor is an operator-visible
           failure (exit 1) even though the local record is durable. */
        else if(cfg.anchor_cmd&&run_audit_anchor(anchor_fd,cfg.anchor_cmd,audit->prev_hash_hex,audit_path)<0){axiom_log(LOG_ERROR,"parent: audit anchor failed\n");audit_failed=1;}
    }
    axiom_audit_close(audit);
    /* An enabled-but-unwritten audit record is an operator-visible
       failure: exit 1 instead of the child's code (unless --no-audit). */
    if(audit_failed||!status_valid)return 1;
    return WIFEXITED(status)?WEXITSTATUS(status):1;
}
