/*
 * KernelGuard - eBPF program (compiled and loaded by bcc at runtime).
 *
 * Hooks syscall entry points with kprobes, decides allow/deny in kernel space
 * from policy maps filled by the Python controller, and (when built with
 * -DKG_CAN_BLOCK) vetoes a syscall with bpf_override_return(-EPERM) so the
 * target process sees EPERM and the real syscall body never runs.
 *
 * Keep the enums below in sync with kernelguard/events.py
 * (tests/test_bpf_source.py checks this).
 */
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>
#include <linux/fs.h>
#include <linux/dcache.h>
#include <linux/socket.h>
#include <linux/in.h>
#include <linux/in6.h>

#define PATH_MAX_K 256
#define KG_EPERM 1
/* O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND | __O_TMPFILE */
#define KG_WRITE_FLAGS (01 | 02 | 0100 | 01000 | 02000 | 020000000)

#ifdef KG_CAN_BLOCK
#define KG_OVERRIDE(ctx) bpf_override_return(ctx, -KG_EPERM)
#else
#define KG_OVERRIDE(ctx) do { } while (0)
#endif

enum { OP_OPEN = 1, OP_CREAT, OP_TRUNCATE, OP_UNLINK, OP_RENAME, OP_MKDIR,
       OP_SYMLINK, OP_CONNECT, OP_SENDTO, OP_SENDMSG, OP_SOCKET, OP_EXECVE,
       OP_EXECVEAT, OP_IOURING, OP_VFS_WRITE };

enum { R_NONE = 0, R_RELATIVE, R_UNSAFE_PATH, R_DENY_RULE, R_DEFAULT,
       R_SOCKET, R_IOURING };

enum { CFG_ENFORCE = 0, CFG_NET_DENY, CFG_FILE_DENY, CFG_EXEC_DENY,
       CFG_REL_DENY, CFG_CGROUP, CFG_HAS_PORTS, CFG_BLOCK_SOCKETS,
       CFG_TRACE_WRITES, CFG_BLOCK_URING };

enum { KIND_FILE = 0, KIND_EXEC = 1 };

struct event_t {
    u64 ts;
    u32 pid;
    u32 tgid;
    u32 op;
    u32 blocked;
    u32 reason;
    u16 family;
    u16 port;
    u8  addr[16];
    u32 extra;
    char comm[16];
    char path[PATH_MAX_K];
};

struct path_key { u32 prefixlen; char path[PATH_MAX_K]; };
struct v4_key   { u32 prefixlen; u8 addr[4]; };
struct v6_key   { u32 prefixlen; u8 addr[16]; };

BPF_HASH(targets, u32, u8, 4096);       /* tgids being sandboxed (PID mode) */
BPF_HASH(first_exec, u32, u8, 64);      /* skip policy for the initial execve */
BPF_ARRAY(cfg, u64, 16);
BPF_PERF_OUTPUT(events);
BPF_PERCPU_ARRAY(ev_scratch, struct event_t, 1);
BPF_PERCPU_ARRAY(key_scratch, struct path_key, 1);

BPF_LPM_TRIE(file_allow, struct path_key, u8, 4096);
BPF_LPM_TRIE(file_deny,  struct path_key, u8, 4096);
BPF_LPM_TRIE(exec_allow, struct path_key, u8, 1024);
BPF_LPM_TRIE(exec_deny,  struct path_key, u8, 1024);
BPF_LPM_TRIE(net4_allow, struct v4_key, u8, 1024);
BPF_LPM_TRIE(net4_deny,  struct v4_key, u8, 1024);
BPF_LPM_TRIE(net6_allow, struct v6_key, u8, 1024);
BPF_LPM_TRIE(net6_deny,  struct v6_key, u8, 1024);
BPF_HASH(net_ports, u16, u8, 256);

static __always_inline u64 cfgv(int k) {
    u64 *v = cfg.lookup(&k);
    return v ? *v : 0;
}

static __always_inline int is_target(void) {
    u64 cg = cfgv(CFG_CGROUP);
    if (cg && bpf_get_current_cgroup_id() == cg)
        return 1;
    u32 tgid = bpf_get_current_pid_tgid() >> 32;
    return targets.lookup(&tgid) != NULL;
}

static __always_inline u16 ntoh16(u16 v) { return (v << 8) | (v >> 8); }

static __always_inline struct event_t *new_event(u32 op, u32 blocked, u32 reason) {
    int z = 0;
    struct event_t *e = ev_scratch.lookup(&z);
    if (!e) return 0;
    u64 pt = bpf_get_current_pid_tgid();
    e->ts = bpf_ktime_get_ns();
    e->pid = (u32)pt;
    e->tgid = pt >> 32;
    e->op = op;
    e->blocked = blocked;
    e->reason = reason;
    e->family = 0;
    e->port = 0;
    e->extra = 0;
    __builtin_memset(e->addr, 0, sizeof(e->addr));
    e->path[0] = 0;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    return e;
}

/* Reject paths that could dodge prefix matching: "." / ".." components and "//". */
static __always_inline int unsafe_path(const char *p) {
    char prev = '/';
    #pragma unroll
    for (int i = 0; i < PATH_MAX_K - 2; i++) {
        char c = p[i];
        if (c == 0) break;
        if (prev == '/') {
            if (c == '/' && i > 0) return 1;
            if (c == '.') {
                char n = p[i + 1];
                if (n == '/' || n == 0) return 1;
                if (n == '.' && (p[i + 2] == '/' || p[i + 2] == 0)) return 1;
            }
        }
        prev = c;
    }
    return 0;
}

/* Returns 1 when the syscall was (or would be, in monitor builds) vetoed. */
static __always_inline int check_path(struct pt_regs *ctx, int kind, u32 op,
                                      const char __user *upath, u32 extra) {
    if (!upath) return 0;
    int z = 0;
    struct path_key *key = key_scratch.lookup(&z);
    if (!key) return 0;
    int n = bpf_probe_read_user_str(key->path, PATH_MAX_K, upath);
    if (n <= 0) return 0;               /* bad pointer: kernel returns EFAULT */
    key->prefixlen = PATH_MAX_K * 8;

    u32 reason = R_NONE;
    if (n >= PATH_MAX_K || unsafe_path(key->path)) {
        reason = R_UNSAFE_PATH;
    } else if (key->path[0] != '/') {
        if (cfgv(CFG_REL_DENY)) reason = R_RELATIVE;
    } else if (kind == KIND_FILE) {
        if (file_deny.lookup(key)) reason = R_DENY_RULE;
        else if (!file_allow.lookup(key) && cfgv(CFG_FILE_DENY)) reason = R_DEFAULT;
    } else {
        if (exec_deny.lookup(key)) reason = R_DENY_RULE;
        else if (!exec_allow.lookup(key) && cfgv(CFG_EXEC_DENY)) reason = R_DEFAULT;
    }

    int block = (reason != R_NONE) && cfgv(CFG_ENFORCE);
#ifndef KG_CAN_BLOCK
    block = 0;
#endif
    struct event_t *e = new_event(op, block, reason);
    if (e) {
        e->extra = extra;
        bpf_probe_read_kernel(e->path, PATH_MAX_K, key->path);
        events.perf_submit(ctx, e, sizeof(*e));
    }
    if (block) {
        KG_OVERRIDE(ctx);
        return 1;
    }
    return 0;
}

static __always_inline int check_sockaddr(struct pt_regs *ctx, const void __user *uaddr,
                                          u32 alen, u32 op) {
    if (!uaddr) return 0;
    u16 family = 0;
    if (bpf_probe_read_user(&family, sizeof(family), uaddr)) return 0;
    if (family != AF_INET && family != AF_INET6) return 0;   /* AF_UNIX etc. not policed */

    u8 raw[16] = {};
    u16 port = 0;
    int is4 = 0;

    if (family == AF_INET) {
        if (alen < sizeof(struct sockaddr_in)) return 0;
        struct sockaddr_in sa = {};
        if (bpf_probe_read_user(&sa, sizeof(sa), uaddr)) return 0;
        port = ntoh16(sa.sin_port);
        __builtin_memcpy(raw, &sa.sin_addr, 4);
        is4 = 1;
    } else {
        if (alen < sizeof(struct sockaddr_in6)) return 0;
        struct sockaddr_in6 sa6 = {};
        if (bpf_probe_read_user(&sa6, sizeof(sa6), uaddr)) return 0;
        port = ntoh16(sa6.sin6_port);
        __builtin_memcpy(raw, &sa6.sin6_addr, 16);
        /* ::ffff:a.b.c.d is IPv4 in disguise - police it with the v4 rules */
        int mapped = (raw[10] == 0xff && raw[11] == 0xff);
        #pragma unroll
        for (int i = 0; i < 10; i++) if (raw[i]) mapped = 0;
        is4 = mapped;
    }

    int allowed = 0, denied = 0;
    if (is4) {
        struct v4_key k = {};
        k.prefixlen = 32;
        if (family == AF_INET) __builtin_memcpy(k.addr, raw, 4);
        else __builtin_memcpy(k.addr, raw + 12, 4);
        denied = net4_deny.lookup(&k) != NULL;
        allowed = net4_allow.lookup(&k) != NULL;
    } else {
        struct v6_key k = {};
        k.prefixlen = 128;
        __builtin_memcpy(k.addr, raw, 16);
        denied = net6_deny.lookup(&k) != NULL;
        allowed = net6_allow.lookup(&k) != NULL;
    }

    u32 reason = R_NONE;
    if (denied) {
        reason = R_DENY_RULE;
    } else {
        if (allowed && cfgv(CFG_HAS_PORTS) && !net_ports.lookup(&port)) allowed = 0;
        if (!allowed && cfgv(CFG_NET_DENY)) reason = R_DEFAULT;
    }

    int block = (reason != R_NONE) && cfgv(CFG_ENFORCE);
#ifndef KG_CAN_BLOCK
    block = 0;
#endif
    struct event_t *e = new_event(op, block, reason);
    if (e) {
        e->family = family;
        e->port = port;
        __builtin_memcpy(e->addr, raw, 16);
        events.perf_submit(ctx, e, sizeof(*e));
    }
    if (block) {
        KG_OVERRIDE(ctx);
        return 1;
    }
    return 0;
}

static __always_inline int simple_violation(struct pt_regs *ctx, u32 op, u32 reason, u32 extra) {
    int block = cfgv(CFG_ENFORCE);
#ifndef KG_CAN_BLOCK
    block = 0;
#endif
    struct event_t *e = new_event(op, block, reason);
    if (e) {
        e->extra = extra;
        events.perf_submit(ctx, e, sizeof(*e));
    }
    if (block) KG_OVERRIDE(ctx);
    return block;
}

/* ------------------------------------------------------------------ files */

int syscall__open(struct pt_regs *ctx, const char __user *filename, int flags, umode_t mode) {
    if (!(flags & KG_WRITE_FLAGS) || !is_target()) return 0;
    check_path(ctx, KIND_FILE, OP_OPEN, filename, flags);
    return 0;
}
int syscall__openat(struct pt_regs *ctx, int dfd, const char __user *filename, int flags, umode_t mode) {
    if (!(flags & KG_WRITE_FLAGS) || !is_target()) return 0;
    check_path(ctx, KIND_FILE, OP_OPEN, filename, flags);
    return 0;
}
int syscall__openat2(struct pt_regs *ctx, int dfd, const char __user *filename,
                     const void __user *how, size_t usize) {
    u64 flags = 0;
    if (bpf_probe_read_user(&flags, sizeof(flags), how)) return 0;
    if (!(flags & KG_WRITE_FLAGS) || !is_target()) return 0;
    check_path(ctx, KIND_FILE, OP_OPEN, filename, (u32)flags);
    return 0;
}
int syscall__creat(struct pt_regs *ctx, const char __user *pathname, umode_t mode) {
    if (!is_target()) return 0;
    check_path(ctx, KIND_FILE, OP_CREAT, pathname, 0);
    return 0;
}
int syscall__truncate(struct pt_regs *ctx, const char __user *path, long length) {
    if (!is_target()) return 0;
    check_path(ctx, KIND_FILE, OP_TRUNCATE, path, 0);
    return 0;
}
int syscall__unlink(struct pt_regs *ctx, const char __user *pathname) {
    if (!is_target()) return 0;
    check_path(ctx, KIND_FILE, OP_UNLINK, pathname, 0);
    return 0;
}
int syscall__unlinkat(struct pt_regs *ctx, int dfd, const char __user *pathname, int flag) {
    if (!is_target()) return 0;
    check_path(ctx, KIND_FILE, OP_UNLINK, pathname, 0);
    return 0;
}
int syscall__rmdir(struct pt_regs *ctx, const char __user *pathname) {
    if (!is_target()) return 0;
    check_path(ctx, KIND_FILE, OP_UNLINK, pathname, 0);
    return 0;
}
int syscall__rename(struct pt_regs *ctx, const char __user *oldname, const char __user *newname) {
    if (!is_target()) return 0;
    if (check_path(ctx, KIND_FILE, OP_RENAME, oldname, 0)) return 0;
    check_path(ctx, KIND_FILE, OP_RENAME, newname, 1);
    return 0;
}
int syscall__renameat(struct pt_regs *ctx, int olddfd, const char __user *oldname,
                      int newdfd, const char __user *newname) {
    if (!is_target()) return 0;
    if (check_path(ctx, KIND_FILE, OP_RENAME, oldname, 0)) return 0;
    check_path(ctx, KIND_FILE, OP_RENAME, newname, 1);
    return 0;
}
int syscall__renameat2(struct pt_regs *ctx, int olddfd, const char __user *oldname,
                       int newdfd, const char __user *newname, unsigned int flags) {
    if (!is_target()) return 0;
    if (check_path(ctx, KIND_FILE, OP_RENAME, oldname, 0)) return 0;
    check_path(ctx, KIND_FILE, OP_RENAME, newname, 1);
    return 0;
}
int syscall__mkdir(struct pt_regs *ctx, const char __user *pathname, umode_t mode) {
    if (!is_target()) return 0;
    check_path(ctx, KIND_FILE, OP_MKDIR, pathname, 0);
    return 0;
}
int syscall__mkdirat(struct pt_regs *ctx, int dfd, const char __user *pathname, umode_t mode) {
    if (!is_target()) return 0;
    check_path(ctx, KIND_FILE, OP_MKDIR, pathname, 0);
    return 0;
}
int syscall__symlink(struct pt_regs *ctx, const char __user *oldname, const char __user *newname) {
    if (!is_target()) return 0;
    check_path(ctx, KIND_FILE, OP_SYMLINK, newname, 0);
    return 0;
}
int syscall__symlinkat(struct pt_regs *ctx, const char __user *oldname, int newdfd,
                       const char __user *newname) {
    if (!is_target()) return 0;
    check_path(ctx, KIND_FILE, OP_SYMLINK, newname, 0);
    return 0;
}

/* Audit only (not error-injectable): per-write trace of the file's basename. */
int trace_vfs_write(struct pt_regs *ctx, struct file *file, const char __user *buf,
                    size_t count, loff_t *pos) {
    if (!cfgv(CFG_TRACE_WRITES) || !is_target()) return 0;
    struct event_t *e = new_event(OP_VFS_WRITE, 0, R_NONE);
    if (!e) return 0;
    e->extra = count;
    struct dentry *de = file->f_path.dentry;
    const unsigned char *name = de->d_name.name;
    bpf_probe_read_kernel_str(e->path, 64, name);
    events.perf_submit(ctx, e, sizeof(*e));
    return 0;
}

/* ---------------------------------------------------------------- network */

int syscall__connect(struct pt_regs *ctx, int fd, const void __user *uaddr, int addrlen) {
    if (!is_target()) return 0;
    check_sockaddr(ctx, uaddr, addrlen, OP_CONNECT);
    return 0;
}
int syscall__sendto(struct pt_regs *ctx, int fd, void __user *buf, size_t len,
                    unsigned int flags, const void __user *addr, int addrlen) {
    if (!addr || !is_target()) return 0;
    check_sockaddr(ctx, addr, addrlen, OP_SENDTO);
    return 0;
}
int syscall__sendmsg(struct pt_regs *ctx, int fd, const void __user *msg, unsigned int flags) {
    if (!is_target()) return 0;
    struct { void *name; int namelen; } m = {};
    if (bpf_probe_read_user(&m, sizeof(m), msg)) return 0;
    if (!m.name) return 0;
    check_sockaddr(ctx, m.name, m.namelen, OP_SENDMSG);
    return 0;
}
int syscall__socket(struct pt_regs *ctx, int family, int type, int protocol) {
    if (!cfgv(CFG_BLOCK_SOCKETS) || !is_target()) return 0;
    if (family == AF_INET || family == AF_INET6 || family == AF_PACKET)
        simple_violation(ctx, OP_SOCKET, R_SOCKET, family);
    return 0;
}
/* io_uring can issue connect/openat without those syscalls: deny the ring. */
int syscall__io_uring_setup(struct pt_regs *ctx, u32 entries, void __user *params) {
    if (!cfgv(CFG_BLOCK_URING) || !is_target()) return 0;
    simple_violation(ctx, OP_IOURING, R_IOURING, entries);
    return 0;
}

/* ------------------------------------------------------------------- exec */

int syscall__execve(struct pt_regs *ctx, const char __user *filename,
                    const char __user *const __user *argv,
                    const char __user *const __user *envp) {
    if (!is_target()) return 0;
    u32 tgid = bpf_get_current_pid_tgid() >> 32;
    if (first_exec.lookup(&tgid)) { first_exec.delete(&tgid); return 0; }
    check_path(ctx, KIND_EXEC, OP_EXECVE, filename, 0);
    return 0;
}
int syscall__execveat(struct pt_regs *ctx, int dfd, const char __user *filename,
                      const char __user *const __user *argv,
                      const char __user *const __user *envp, int flags) {
    if (!is_target()) return 0;
    u32 tgid = bpf_get_current_pid_tgid() >> 32;
    if (first_exec.lookup(&tgid)) { first_exec.delete(&tgid); return 0; }
    check_path(ctx, KIND_EXEC, OP_EXECVEAT, filename, flags);
    return 0;
}

/* ------------------------------------------ PID-mode process-tree tracking */

TRACEPOINT_PROBE(sched, sched_process_fork) {
    if (!is_target()) return 0;            /* current task is the parent */
    u32 child = args->child_pid;
    u8 one = 1;
    targets.update(&child, &one);
    return 0;
}
TRACEPOINT_PROBE(sched, sched_process_exit) {
    u64 pt = bpf_get_current_pid_tgid();
    u32 tgid = pt >> 32;
    if (tgid == (u32)pt) targets.delete(&tgid);
    return 0;
}
