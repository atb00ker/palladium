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
#ifdef PD138_PUBLISHED_REPLY
    if (index && hook == HOST_VETH && tcp->syn && !tcp->ack)
        ambiguous_reply();
#endif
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
#ifdef PD138_PUBLISHED_REPLY
    if (hook == SOCKET_RECV)
        reply_ingress(segment);
#endif
    return index == 0;
}

SEC("tcx/egress")
int observe_veth(struct __sk_buff *skb)
{
#ifdef PD138_PUBLISHED_REPLY
    const struct pd_reply_binding *binding = bound_reply();
    if (!binding || skb->ifindex != binding->veth || skb->ingress_ifindex != binding->ingress)
        return TCX_NEXT;
#endif
    struct ethhdr eth;
    struct iphdr ip;
    struct tcphdr tcp;
    if (!bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth)) && eth.h_proto == bpf_htons(ETH_P_IP) &&
        record_tcp(skb, sizeof(eth), HOST_VETH, &ip, &tcp) && tcp.syn && !tcp.ack) {
#ifdef PD138_PUBLISHED_REPLY
        if (((const __u8 *)&tcp)[13] != 2 || tcp.ack_seq ||
            bpf_ntohs(ip.tot_len) != sizeof(ip) + 4 * tcp.doff)
            return TCX_NEXT;
        observe_conntrack(skb, &ip, tcp.source, tcp.dest, IPPROTO_TCP, bpf_ntohl(tcp.seq));
#else
        observe_conntrack(skb, &ip, tcp.source, tcp.dest, IPPROTO_TCP);
#endif
    }
    return TCX_NEXT;
}

SEC("cgroup_skb/ingress")
int observe_recv(struct __sk_buff *skb)
{
#ifdef PD138_PUBLISHED_REPLY
    const struct pd_reply_binding *binding = bound_reply();
    if (!binding || bpf_skb_cgroup_id(skb) != binding->child_cgroup)
        return 1;
#endif
    struct iphdr ip;
    struct tcphdr tcp;
    if (skb->protocol == bpf_htons(ETH_P_IP))
        record_tcp(skb, 0, SOCKET_RECV, &ip, &tcp);
    return 1;
}

#ifndef PD138_PUBLISHED_REPLY
SEC("cgroup_skb/egress")
int observe_send(struct __sk_buff *skb)
{
    struct iphdr ip;
    struct tcphdr tcp;
    if (skb->protocol == bpf_htons(ETH_P_IP))
        record_tcp(skb, 0, SOCKET_SEND, &ip, &tcp);
    return 1;
}
#else
static __always_inline int trial_reply(struct __sk_buff *skb)
{
    const struct pd_reply_binding *binding = bound_reply();
    if (!binding || bpf_skb_cgroup_id(skb) != binding->child_cgroup)
        return 0;
    struct iphdr ip;
    struct tcphdr tcp;
    if (bpf_skb_load_bytes(skb, 0, &ip, sizeof(ip)) ||
        ip.saddr != bpf_htonl(PD_REPLY_EDGE) || ip.daddr != bpf_htonl(PD_REPLY_PEER) ||
        bpf_skb_load_bytes(skb, sizeof(ip), &tcp, sizeof(tcp)))
        return 0;
    const __u32 size = bpf_ntohs(ip.tot_len);
    const __u32 headers = sizeof(ip) + 4 * tcp.doff;
    if (tcp.doff < 5 || size < headers || size > skb->len)
        return 0;

    const __u16 dest = bpf_ntohs(tcp.dest);
    const __u8 flags = ((const __u8 *)&tcp)[13];
    const __u64 cookie = bpf_get_socket_cookie(skb);
    const struct pd_reply_evidence *data = reply_phase(PD_DATA);
    const struct pd_reply_evidence *listener = reply_phase(PD_LISTENER_SYN);
    if (data && listener && !reply_phase(PD_ECHO) && dest == PD_REPLY_EXTRA_PORT &&
        flags == 2 && size == headers && cookie && cookie != data->cookie && cookie != listener->cookie) {
        /* Evidence of a denied active SYN is never consumed as a reply grant. */
        struct pd_reply_evidence active = { .cookie = cookie, .port = dest };
        record_reply(PD_ACTIVE_DROP, &active);
        return 0;
    }

    if (tcp.source != bpf_htons(PD_REPLY_EDGE_PORT))
        return 0;
    record_tcp(skb, 0, SOCKET_SEND, &ip, &tcp);
    const struct pd_reply_evidence *request = reply_phase(PD_REQUEST);
    struct bpf_sock *sock = skb->sk;
    if (!request || !listener || !sock || dest != request->port)
        return 0;
    const __u32 sequence = bpf_ntohl(tcp.seq);
    const __u32 ack = bpf_ntohl(tcp.ack_seq);
    if (flags == 18 && size == headers && cookie == listener->cookie &&
        sock->state == BPF_TCP_LISTEN && sequence == request->server_isn && ack == request->client_isn + 1U)
        return grant_reply(PD_SYNACK, request);

    if (data && (flags == 16 || flags == 24) && size == headers + 2 && cookie == data->cookie &&
        sock->state == BPF_TCP_ESTABLISHED && sequence == data->server_isn + 1U && ack == data->client_isn + 3U)
        return grant_reply(PD_ECHO, data);
    return 0;
}
#endif
