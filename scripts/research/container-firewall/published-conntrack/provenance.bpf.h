/* QEMU-only fentry observations. The first cgroup SYN selects the listener. */
#include <bpf/bpf_tracing.h>

struct sock_common {
    __be32 skc_daddr;
    __be32 skc_rcv_saddr;
    __be16 skc_dport;
    __u16 skc_num;
    __u16 skc_family;
    __u8 skc_state;
    struct { __s64 counter; } skc_cookie;
    struct sock *skc_listener;
};

struct sock {
    struct sock_common __sk_common;
    __u16 sk_protocol;
};

struct request_sock { struct sock_common __req_common; };
struct tcp_request_sock {
    __u32 rcv_isn;
    __u32 snt_isn;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct request_log);
} requests SEC(".maps");

static __always_inline int matches_peer(const struct sock_common *common,
                                        const struct segment *syn)
{
    return BPF_CORE_READ(common, skc_family) == 2 &&
           BPF_CORE_READ(common, skc_rcv_saddr) == syn->dest &&
           BPF_CORE_READ(common, skc_num) == SERVICE &&
           BPF_CORE_READ(common, skc_daddr) == syn->source &&
           BPF_CORE_READ(common, skc_dport) == bpf_htons(syn->source_port);
}

static __always_inline int trace_request(const struct sock *listener,
                                         const struct request_sock *request,
                                         struct sock *child, __u32 kind)
{
#ifdef PD138_PUBLISHED_REPLY
    if (!bound_reply() || !reply_phase(PD_LISTENER_SYN))
        return 0;
#endif
    __u32 key = SOCKET_RECV;
    const struct event *event = bpf_map_lookup_elem(&observations, &key);
    if (!event || !event->count)
        return 0;
    const struct segment *syn = &event->segments[0];
    if (!syn->cookie || syn->state != BPF_TCP_LISTEN || syn->flags != 2 || syn->payload ||
        !is_peer(syn->source) || !syn->source_port || !syn->dest || syn->dest_port != SERVICE)
        return 0;
    if (BPF_CORE_READ(listener, __sk_common.skc_cookie.counter) != syn->cookie ||
        BPF_CORE_READ(listener, __sk_common.skc_state) != BPF_TCP_LISTEN ||
        BPF_CORE_READ(listener, sk_protocol) != IPPROTO_TCP ||
        BPF_CORE_READ(request, __req_common.skc_listener, __sk_common.skc_cookie.counter) != syn->cookie ||
        !matches_peer(&request->__req_common, syn))
        return 0;

    const struct tcp_request_sock *tcp = (const struct tcp_request_sock *)request;
    struct request_sample sample = { .listener = syn->cookie, .kind = kind };
    if (BPF_CORE_READ_INTO(&sample.client_isn, tcp, rcv_isn) ||
        BPF_CORE_READ_INTO(&sample.server_isn, tcp, snt_isn) || sample.client_isn != syn->sequence)
        return 0;
#ifdef PD138_REQUEST_COOKIE
    if (!child && kind == 0) {
        /* request_sock starts with sock_common. Generate its cookie before clone. */
        sample.request_cookie = bpf_get_socket_cookie((void *)request);
    } else if (BPF_CORE_READ_INTO(&sample.request_cookie, request, __req_common.skc_cookie.counter)) {
        return 0;
    }
#endif
    if (child) {
        if (!matches_peer(&child->__sk_common, syn) || BPF_CORE_READ(child, sk_protocol) != IPPROTO_TCP)
            return 0;
        sample.handoff = 1;
#ifdef PD138_REQUEST_COOKIE
        /* Read the inherited cookie without initializing it on the child. */
        if (BPF_CORE_READ_INTO(&sample.child, child, __sk_common.skc_cookie.counter))
            return 0;
#else
        sample.child = bpf_get_socket_cookie(child);
#endif
    }
#ifdef PD138_PUBLISHED_REPLY
    reply_request(&sample);
#endif
    sample.time_ns = bpf_ktime_get_ns();
    __u32 slot = 0;
    struct request_log *log = bpf_map_lookup_elem(&requests, &slot);
    if (log) {
        __u64 index = __sync_fetch_and_add(&log->count, 1);
        if (index < MAX_SEGMENTS)
            log->samples[index] = sample;
    }
    return 0;
}

SEC("fentry/tcp_make_synack")
int BPF_PROG(trace_synack, const struct sock *listener, void *dst,
             struct request_sock *request, void *options, __u32 kind)
{
    return trace_request(listener, request, NULL, kind);
}

/* Observe the owned request before the queue insertion can be inlined. */
SEC("fentry/inet_csk_complete_hashdance")
int BPF_PROG(trace_handoff, struct sock *listener, struct sock *child,
             struct request_sock *request, __u8 own_req)
{
    if (own_req != 1 || !child)
        return 0;
    return trace_request(listener, request, child, 0);
}
