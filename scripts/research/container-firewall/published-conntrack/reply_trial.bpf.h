#ifndef PD138_REPLY_TRIAL_BPF_H
#define PD138_REPLY_TRIAL_BPF_H

#include "reply_trial.h"

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __type(key, __u32);
    __type(value, struct pd_reply_binding);
} reply_binding SEC(".maps");

/* The loader freezes userspace writes while the map is empty. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, PD_REPLY_PHASES);
    __type(key, __u32);
    __type(value, struct pd_reply_evidence);
} reply_evidence SEC(".maps");

static __always_inline const struct pd_reply_binding *bound_reply(void)
{
    __u32 zero = 0;
    const struct pd_reply_binding *binding = bpf_map_lookup_elem(&reply_binding, &zero);
    if (!binding || bpf_ktime_get_ns() >= binding->deadline)
        return NULL;
    return binding;
}

static __always_inline const struct pd_reply_evidence *reply_phase(__u32 phase)
{
    return bpf_map_lookup_elem(&reply_evidence, &phase);
}

static __always_inline int record_reply(__u32 phase, const struct pd_reply_evidence *source)
{
    struct pd_reply_evidence copy = *source;
    return bpf_map_update_elem(&reply_evidence, &phase, &copy, BPF_NOEXIST) == 0;
}

static __always_inline void ambiguous_reply(void)
{
    const struct pd_reply_evidence empty = {0};
    record_reply(PD_AMBIGUOUS, &empty);
}

static __always_inline int grant_reply(__u32 phase, const struct pd_reply_evidence *proof)
{
    return bound_reply() && !reply_phase(PD_AMBIGUOUS) && record_reply(phase, proof) &&
           !reply_phase(PD_AMBIGUOUS);
}

static __always_inline void reply_host(const struct ct_observation *ct, __u32 sequence)
{
    const struct ct_tuple *original = &ct->original;
    const struct ct_tuple *reply = &ct->reply;
    const unsigned long dnat = IPS_DST_NAT | IPS_DST_NAT_DONE | IPS_CONFIRMED;
    if (ct->lookup_error || ct->other_zone_error != -ENOENT || ct->read_failed ||
        ct->lookup_direction != IP_CT_DIR_REPLY || ct->zone || ct->zone_direction != 3 ||
        (ct->status & dnat) != dnat ||
        (ct->status & (IPS_SRC_NAT | IPS_DYING | IPS_SEEN_REPLY | IPS_ASSURED)) ||
        original->family != 2 || reply->family != 2 ||
        original->protocol != IPPROTO_TCP || reply->protocol != IPPROTO_TCP ||
        original->direction != IP_CT_DIR_ORIGINAL || reply->direction != IP_CT_DIR_REPLY ||
        original->source != bpf_htonl(PD_REPLY_PEER) || original->dest != bpf_htonl(PD_REPLY_HOST) ||
        original->dest_port != bpf_htons(PD_REPLY_PUBLIC_PORT) || !original->source_port ||
        reply->source != bpf_htonl(PD_REPLY_EDGE) || reply->dest != original->source ||
        reply->source_port != bpf_htons(PD_REPLY_EDGE_PORT) || reply->dest_port != original->source_port)
        return;

    struct pd_reply_evidence evidence = {
        .client_isn = sequence,
        .port = bpf_ntohs(original->source_port),
    };
    record_reply(PD_HOST_SYN, &evidence);
}

static __always_inline void reply_ingress(const struct segment *packet)
{
    const struct pd_reply_evidence *host = reply_phase(PD_HOST_SYN);
    if (!host || packet->source != bpf_htonl(PD_REPLY_PEER) ||
        packet->dest != bpf_htonl(PD_REPLY_EDGE) ||
        packet->source_port != host->port || packet->dest_port != PD_REPLY_EDGE_PORT ||
        !packet->cookie)
        return;

    if (packet->flags == 2 && !packet->payload && !packet->ack &&
        packet->state == BPF_TCP_LISTEN && packet->sequence == host->client_isn) {
        struct pd_reply_evidence listener = *host;
        listener.cookie = packet->cookie;
        record_reply(PD_LISTENER_SYN, &listener);
        return;
    }

    const struct pd_reply_evidence *child = reply_phase(PD_CHILD);
    if (child && packet->state == BPF_TCP_ESTABLISHED && packet->cookie == child->cookie &&
        (packet->flags == 16 || packet->flags == 24) && packet->payload == 2 &&
        packet->sequence == child->client_isn + 1U && packet->ack == child->server_isn + 1U)
        record_reply(PD_DATA, child);
}

static __always_inline void reply_request(const struct request_sample *sample)
{
    const struct pd_reply_evidence *listener = reply_phase(PD_LISTENER_SYN);
    if (!listener || listener->cookie != sample->listener || listener->client_isn != sample->client_isn ||
        sample->kind || !sample->request_cookie || sample->request_cookie == listener->cookie)
        return;
    if (!sample->handoff) {
        struct pd_reply_evidence evidence = *listener;
        evidence.cookie = sample->request_cookie;
        evidence.server_isn = sample->server_isn;
        if (!record_reply(PD_REQUEST, &evidence)) {
            const struct pd_reply_evidence *request = reply_phase(PD_REQUEST);
            if (!request || request->cookie != evidence.cookie || request->server_isn != evidence.server_isn)
                ambiguous_reply();
        }
    } else {
        const struct pd_reply_evidence *synack = reply_phase(PD_SYNACK);
        if (synack && synack->cookie == sample->request_cookie && synack->cookie == sample->child &&
            synack->server_isn == sample->server_isn)
            record_reply(PD_CHILD, synack);
    }
}

#endif
