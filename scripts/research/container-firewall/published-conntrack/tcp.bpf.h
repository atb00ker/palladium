/* IPv4 only. Capture the first exchange and retain retransmissions separately. */
#include <linux/tcp.h>

static __always_inline int record_tcp(struct __sk_buff *skb, __u32 offset, __u32 hook,
                                     struct iphdr *ip, struct tcphdr *tcp)
{
    if (bpf_skb_load_bytes(skb, offset, ip, sizeof(*ip)) ||
        ip->version != 4 || ip->ihl != 5 || ip->protocol != IPPROTO_TCP ||
        (ip->frag_off & bpf_htons(0x3fff)) ||
        bpf_skb_load_bytes(skb, offset + sizeof(*ip), tcp, sizeof(*tcp)))
        return 0;
    if (hook == SOCKET_SEND) {
        if (!is_peer(ip->daddr) || tcp->source != bpf_htons(SERVICE))
            return 0;
    } else if (!is_peer(ip->saddr) || tcp->dest != bpf_htons(SERVICE)) {
        return 0;
    }

    __u32 key = hook;
    struct event *event = bpf_map_lookup_elem(&observations, &key);
    if (!event)
        return 0;
    __u64 index = __sync_fetch_and_add(&event->count, 1);
    __u32 total = bpf_ntohs(ip->tot_len);
    __u32 headers = sizeof(*ip) + 4 * tcp->doff;
    if (index >= MAX_SEGMENTS || tcp->doff < 5 || total < headers || total + offset > skb->len)
        return 0;
    struct segment *segment = &event->segments[index];
    segment->time_ns = bpf_ktime_get_ns();
    segment->source = ip->saddr;
    segment->dest = ip->daddr;
    segment->source_port = bpf_ntohs(tcp->source);
    segment->dest_port = bpf_ntohs(tcp->dest);
    segment->sequence = bpf_ntohl(tcp->seq);
    segment->ack = bpf_ntohl(tcp->ack_seq);
    segment->flags = ((const __u8 *)tcp)[13];
    segment->payload = total - headers;
    if (hook != HOST_VETH) {
        struct bpf_sock *sock = skb->sk;
        segment->state = sock ? sock->state : 0;
        segment->cookie = bpf_get_socket_cookie(skb);
    }
    return index == 0;
}

SEC("tcx/egress")
int observe_veth(struct __sk_buff *skb)
{
    struct ethhdr eth;
    struct iphdr ip;
    struct tcphdr tcp;
    if (!bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth)) && eth.h_proto == bpf_htons(ETH_P_IP) &&
        record_tcp(skb, sizeof(eth), HOST_VETH, &ip, &tcp) && tcp.syn && !tcp.ack)
        observe_conntrack(skb, &ip, tcp.source, tcp.dest, IPPROTO_TCP);
    return TCX_NEXT;
}

SEC("cgroup_skb/ingress")
int observe_recv(struct __sk_buff *skb)
{
    struct iphdr ip;
    struct tcphdr tcp;
    if (skb->protocol == bpf_htons(ETH_P_IP))
        record_tcp(skb, 0, SOCKET_RECV, &ip, &tcp);
    return 1;
}

SEC("cgroup_skb/egress")
int observe_send(struct __sk_buff *skb)
{
    struct iphdr ip;
    struct tcphdr tcp;
    if (skb->protocol == bpf_htons(ETH_P_IP))
        record_tcp(skb, 0, SOCKET_SEND, &ip, &tcp);
    return 1;
}
