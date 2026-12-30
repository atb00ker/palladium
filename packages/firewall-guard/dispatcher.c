#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} policy_slot SEC(".maps");

SEC("cgroup_skb/egress")
int pd_dispatch(struct __sk_buff *packet)
{
    bpf_tail_call(packet, &policy_slot, 0);
    return 0;
}

char LICENSE[] SEC("license") = "MIT";
