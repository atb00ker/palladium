// cgroup_skb runs before a bridge, NAT or a shared userspace forwarder.
// Only ordinary TCP/UDP clients with direct IPv4/IPv6 headers are supported.
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

// The first eight bits distinguish families, including both /0 defaults.
// Keep the layout in sync with policy::key.
struct destination {
    __u32 bits;
    __u8 family;
    __u8 address[16];
    __u8 reserved[3];
};

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 258);
    __uint(map_flags, BPF_F_NO_PREALLOC | BPF_F_RDONLY_PROG);
    __type(key, struct destination);
    __type(value, __u8);
} prefixes SEC(".maps");

// Four allow/drop pairs for TCP4, UDP4, TCP6, UDP6. No addresses or payloads.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 8);
    __type(key, __u32);
    __type(value, __u64);
} counts SEC(".maps");

// Docker's bridge needs kernel neighbour discovery. The trusted supervisor
// must exclude raw sockets and NET_RAW. Only NS/NA, with no option or one
// Ethernet link-layer option, qualify for this maintenance path.
static __always_inline int neighbor(struct __sk_buff *skb, const struct ipv6hdr *ip)
{
    __u8 packet[32];
    __u16 size = bpf_ntohs(ip->payload_len);

    if (ip->hop_limit != 255 || (size != 24 && size != 32))
        return 0;
    if (bpf_skb_load_bytes(skb, sizeof(*ip), packet, 24))
        return 0;
    if ((packet[0] != 135 && packet[0] != 136) || packet[1])
        return 0;
    if (size == 24)
        return 1;
    if (bpf_skb_load_bytes(skb, sizeof(*ip) + 24, packet + 24, 8))
        return 0;
    return packet[24] == (packet[0] == 135 ? 1 : 2) && packet[25] == 1;
}

SEC("cgroup_skb/egress")
int pd_egress(struct __sk_buff *skb)
{
    struct destination key = {};
    __u8 protocol;

    if (skb->protocol == bpf_htons(ETH_P_IP)) {
        struct iphdr ip;
        if (bpf_skb_load_bytes(skb, 0, &ip, sizeof(ip)) ||
            ip.version != 4 || ip.ihl != 5 || (ip.frag_off & bpf_htons(0x3fff)))
            return 0;
        key.bits = 40;
        key.family = 4;
        __builtin_memcpy(key.address, &ip.daddr, 4);
        protocol = ip.protocol;
    } else if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr ip;
        if (bpf_skb_load_bytes(skb, 0, &ip, sizeof(ip)) || ip.version != 6)
            return 0;
        if (ip.nexthdr == IPPROTO_ICMPV6)
            return neighbor(skb, &ip);
        key.bits = 136;
        key.family = 6;
        __builtin_memcpy(key.address, &ip.daddr, 16);
        protocol = ip.nexthdr;
    } else {
        return 0;
    }
    if (protocol != IPPROTO_TCP && protocol != IPPROTO_UDP)
        return 0;

    const __u8 *action = bpf_map_lookup_elem(&prefixes, &key);
    int allow = action && *action == 1;
#ifdef PD138_PUBLISHED_REPLY
    if (!allow && protocol == IPPROTO_TCP && key.family == 4 && trial_reply(skb))
        return 1;
#endif
    __u32 index = 4 * (key.family == 6) + 2 * (protocol == IPPROTO_UDP) + allow;
    __u64 *count = bpf_map_lookup_elem(&counts, &index);
    if (count)
        __sync_fetch_and_add(count, 1);
    return allow;
}

#ifndef PD138_PUBLISHED_REPLY
char LICENSE[] SEC("license") = "MIT";
#endif
