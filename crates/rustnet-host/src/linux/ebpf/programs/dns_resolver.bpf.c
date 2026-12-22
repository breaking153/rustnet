// Only the architecture's register ABI is used. No kernel field relocations.
#define BPF_NO_PRESERVE_ACCESS_INDEX
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

// Native-endian ABI shared with linux/resolver.rs.
struct resolver_call {
    __u64 start_ns;
    __u64 end_ns;
    __u64 pid_tgid;
    char comm[16];
    char host[256];
};
_Static_assert(sizeof(struct resolver_call) == 296, "resolver ABI mismatch");

struct pending_call {
    struct resolver_call call;
    __u32 nested;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64);
    __type(value, struct pending_call);
} starts SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __type(key, __u32);
    __type(value, __u32);
} events SEC(".maps");

// A libc wrapper can call another instrumented symbol on the same thread.
// Keep the outer latency. Recover stale slots left by a missed return.
SEC("uprobe")
int resolver_enter(struct pt_regs *ctx)
{
    __u64 id = bpf_get_current_pid_tgid();
    __u64 now = bpf_ktime_get_ns();
    struct pending_call *outer = bpf_map_lookup_elem(&starts, &id);
    if (outer && now - outer->call.start_ns < 120000000000ULL) {
        outer->nested++;
        return 0;
    }
    if (outer)
        bpf_map_delete_elem(&starts, &id);

    const char *node = (const char *)PT_REGS_PARM1(ctx);
    if (!node || !(id >> 32))
        return 0;

    struct pending_call pending = {};
    pending.call.start_ns = now;
    pending.call.pid_tgid = id;
    long n = bpf_probe_read_user_str(pending.call.host, sizeof(pending.call.host), node);
    if (n <= 1 || n == sizeof(pending.call.host))
        return 0;
    bpf_get_current_comm(pending.call.comm, sizeof(pending.call.comm));
    bpf_map_update_elem(&starts, &id, &pending, BPF_ANY);
    return 0;
}

SEC("uretprobe")
int resolver_exit(struct pt_regs *ctx)
{
    __u64 id = bpf_get_current_pid_tgid();
    struct pending_call *pending = bpf_map_lookup_elem(&starts, &id);
    if (!pending)
        return 0;
    if (pending->nested) {
        pending->nested--;
        return 0;
    }
    pending->call.end_ns = bpf_ktime_get_ns();
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &pending->call, sizeof(pending->call));
    bpf_map_delete_elem(&starts, &id);
    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
