// Fixed experimental addresses only. The two objects have independent counters.
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/in.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 10);
    __type(key, __u32);
    __type(value, __u64);
} counts SEC(".maps");

static __always_inline void count(__u32 key)
{
    __u64 *value = bpf_map_lookup_elem(&counts, &key);
    if (value)
        __sync_fetch_and_add(value, 1);
}

// The marker only demonstrates visibility in this synthetic ClientHello.
static __always_inline void observe(struct __sk_buff *skb, __u32 family)
{
    unsigned char data[256];
    if (bpf_skb_load_bytes(skb, 0, data, sizeof(data)))
        return;
    for (int i = 0; i <= 244; i++) {
        if (__builtin_memcmp(&data[i], "sibling.test", 12) == 0) {
            count(8 + family);
            break;
        }
    }
}

static __always_inline int record(struct __sk_buff *skb, __u32 family,
                                  __u8 protocol, int allow)
{
    if (protocol != IPPROTO_TCP && protocol != IPPROTO_UDP)
        return 0;
    count(4 * family + (protocol == IPPROTO_UDP ? 2 : 0) + allow);
    if (allow && protocol == IPPROTO_TCP)
        observe(skb, family);
    return allow;
}

SEC("cgroup_skb/egress")
int destination(struct __sk_buff *skb)
{
    if (skb->protocol == bpf_htons(ETH_P_IP)) {
        struct iphdr ip;
        if (bpf_skb_load_bytes(skb, 0, &ip, sizeof(ip)))
            return 0;
#if PUBLIC
        int allow = ip.daddr == bpf_htonl(0xc6336402); // 198.51.100.2
#else
        int allow = ip.daddr == bpf_htonl(0x0ad30002); // 10.211.0.2
#endif
        return record(skb, 0, ip.protocol, allow);
    }
    if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr ip;
        if (bpf_skb_load_bytes(skb, 0, &ip, sizeof(ip)))
            return 0;
        if (ip.nexthdr == IPPROTO_ICMPV6) {
            __u8 type;
            if (bpf_skb_load_bytes(skb, sizeof(ip), &type, 1))
                return 0;
            return type == 135 || type == 136;
        }
        const __be32 *addr = ip.daddr.s6_addr32;
#if PUBLIC
        int prefix = addr[0] == bpf_htonl(0x20010db8); // 2001:db8::2
#else
        int prefix = addr[0] == bpf_htonl(0xfdab0000); // fdab::2
#endif
        int allow = prefix && !addr[1] && !addr[2] && addr[3] == bpf_htonl(2);
        return record(skb, 1, ip.nexthdr, allow);
    }
    return 0;
}

char LICENSE[] SEC("license") = "MIT";
