// QEMU fixture only. Enforce the local TCP hop independently of connect hooks.
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

SEC("cgroup_skb/egress")
int pd139gate(struct __sk_buff *skb)
{
    __be16 port;
    __u32 offset;
    if (skb->protocol == bpf_htons(ETH_P_IP)) {
        struct iphdr ip;
        if (bpf_skb_load_bytes(skb, 0, &ip, sizeof(ip)) ||
            ip.version != 4 || ip.ihl != 5 || ip.protocol != IPPROTO_TCP ||
            (ip.frag_off & bpf_htons(0x3fff)) ||
            ip.daddr != bpf_htonl(0x7f000001))
            return 0;
        offset = sizeof(ip);
    } else if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr ip;
        if (bpf_skb_load_bytes(skb, 0, &ip, sizeof(ip)) ||
            ip.version != 6 || ip.nexthdr != IPPROTO_TCP ||
            ip.daddr.s6_addr32[0] || ip.daddr.s6_addr32[1] ||
            ip.daddr.s6_addr32[2] || ip.daddr.s6_addr32[3] != bpf_htonl(1))
            return 0;
        offset = sizeof(ip);
    } else {
        return 0;
    }
    return !bpf_skb_load_bytes(skb, offset + 2, &port, sizeof(port)) &&
           port == bpf_htons(28139);
}

char LICENSE[] SEC("license") = "MIT";
