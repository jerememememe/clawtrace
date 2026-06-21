#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

#define KIND_EXEC    1
#define KIND_OPEN    2
#define KIND_CONNECT 3
#define PATH_MAX_LEN 256

struct ct_event {
    __u32 kind;
    __u32 pid;
    __u32 ppid;
    __u32 write;        // open: opened for write
    __u16 family;       // connect: AF_INET / AF_INET6
    __u16 port;         // connect: dest port (host order)
    __u32 daddr;        // connect: IPv4 dest
    char  path[PATH_MAX_LEN];   // exec: binary, open: path
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} events SEC(".maps");

static __always_inline __u32 ppid_of_current(void)
{
    struct task_struct *t = (struct task_struct *)bpf_get_current_task();
    return (__u32)BPF_CORE_READ(t, real_parent, tgid);
}

SEC("tracepoint/syscalls/sys_enter_execve")
int tp_execve(struct trace_event_raw_sys_enter *ctx)
{
    struct ct_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;
    e->kind = KIND_EXEC;
    e->pid  = bpf_get_current_pid_tgid() >> 32;
    e->ppid = ppid_of_current();
    e->write = 0; e->family = 0; e->port = 0; e->daddr = 0;
    const char *filename = (const char *)ctx->args[0];
    bpf_probe_read_user_str(&e->path, sizeof(e->path), filename);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_openat")
int tp_openat(struct trace_event_raw_sys_enter *ctx)
{
    struct ct_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;
    e->kind = KIND_OPEN;
    e->pid  = bpf_get_current_pid_tgid() >> 32;
    e->ppid = ppid_of_current();
    int flags = (int)ctx->args[2];
    e->write = (flags & (O_WRONLY | O_RDWR | O_CREAT)) ? 1 : 0;
    e->family = 0; e->port = 0; e->daddr = 0;
    const char *pathname = (const char *)ctx->args[1];
    bpf_probe_read_user_str(&e->path, sizeof(e->path), pathname);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_connect")
int tp_connect(struct trace_event_raw_sys_enter *ctx)
{
    struct sockaddr *uaddr = (struct sockaddr *)ctx->args[1];
    __u16 family = 0;
    bpf_probe_read_user(&family, sizeof(family), &uaddr->sa_family);
    if (family != AF_INET)          // IPv6 handled by userspace fallback in loader
        return 0;

    struct ct_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;
    e->kind = KIND_CONNECT;
    e->pid  = bpf_get_current_pid_tgid() >> 32;
    e->ppid = ppid_of_current();
    e->write = 0; e->path[0] = 0;
    struct sockaddr_in sin = {};
    bpf_probe_read_user(&sin, sizeof(sin), uaddr);
    e->family = AF_INET;
    e->port   = bpf_ntohs(sin.sin_port);
    e->daddr  = sin.sin_addr.s_addr;
    bpf_ringbuf_submit(e, 0);
    return 0;
}
