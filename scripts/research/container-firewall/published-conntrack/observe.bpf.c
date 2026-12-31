/* Disposable QEMU observation. The three hooks leave packet verdicts unchanged. */
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/udp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include <bpf/bpf_core_read.h>
#include <linux/netfilter/nf_conntrack_common.h>
#include <linux/netfilter/nf_conntrack_tuple_common.h>

#include "events.h"
#ifdef PD138_PUBLISHED_REPLY
#if !defined(PD138_TCP) || !defined(PD138_PROVENANCE) || !defined(PD138_REQUEST_COOKIE)
#error "The published reply trial requires the IPv4 request cookie observer"
#endif
#include <linux/errno.h>
#include "reply_trial.bpf.h"
#endif

#ifdef PD138_IPV6
typedef struct ipv6hdr packet_header;
#define ETHER_TYPE ETH_P_IPV6
#define CT_ADDRESS in6
#define SOCK_TUPLE ipv6

static __always_inline int is_peer(packet_address address)
{
    /* fdab::2 on the private fixture link */
    return address.s6_addr32[0] == bpf_htonl(0xfdab0000) &&
           !address.s6_addr32[1] && !address.s6_addr32[2] &&
           address.s6_addr32[3] == bpf_htonl(2);
}
#else
typedef struct iphdr packet_header;
#define ETHER_TYPE ETH_P_IP
#define CT_ADDRESS ip
#define SOCK_TUPLE ipv4

static __always_inline int is_peer(packet_address address)
{
    return address == bpf_htonl(0x0ad30002); /* 10.211.0.2 */
}
#endif

#define SERVICE 28152
#define EXTRA 28151

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, STAGES);
    __type(key, __u32);
    __type(value, struct event);
} observations SEC(".maps");

#ifndef PD138_TCP
static __always_inline int read_udp(struct __sk_buff *skb, __u32 offset,
                                   packet_header *ip, struct udphdr *udp)
{
    if (bpf_skb_load_bytes(skb, offset, ip, sizeof(*ip)))
        return 0;
#ifdef PD138_IPV6
    /* Fixed IPv6 header and the fixture's two-byte UDP payload only. */
    return ip->version == 6 && ip->nexthdr == IPPROTO_UDP &&
           ip->payload_len == bpf_htons(sizeof(*udp) + 2) &&
           !bpf_skb_load_bytes(skb, offset + sizeof(*ip), udp, sizeof(*udp)) &&
           udp->len == ip->payload_len;
#else
    return ip->version == 4 && ip->ihl == 5 && ip->protocol == IPPROTO_UDP &&
           !(ip->frag_off & bpf_htons(0x3fff)) &&
           !bpf_skb_load_bytes(skb, offset + sizeof(*ip), udp, sizeof(*udp));
#endif
}

static __always_inline void record(__u32 stage, const packet_header *ip,
                                   const struct udphdr *udp, __u64 cookie)
{
    struct event *event = bpf_map_lookup_elem(&observations, &stage);
    if (!event)
        return;
    event->time_ns = bpf_ktime_get_ns();
    event->cookie = cookie;
    event->source = ip->saddr;
    event->dest = ip->daddr;
    event->source_port = bpf_ntohs(udp->source);
    event->dest_port = bpf_ntohs(udp->dest);
    __sync_fetch_and_add(&event->count, 1);
}

#endif

struct bpf_ct_opts {
    __s32 netns_id;
    __s32 error;
    __u8 l4proto;
    __u8 dir;
    __u16 ct_zone_id;
    __u8 ct_zone_dir;
    __u8 reserved[3];
};

_Static_assert(sizeof(struct bpf_ct_opts) == 16, "Debian zone-aware options required");

/* Field names relocate against the kernel BTF. No kernel offsets are built in. */
union nf_inet_addr___pd138 { packet_address CT_ADDRESS; };
union nf_conntrack_man_proto___pd138 { __be16 all; };

struct nf_conntrack_man___pd138 {
    union nf_inet_addr___pd138 u3;
    union nf_conntrack_man_proto___pd138 u;
    __u16 l3num;
};

struct nf_conntrack_tuple___pd138 {
    struct nf_conntrack_man___pd138 src;
    struct {
        union nf_inet_addr___pd138 u3;
        union { __be16 all; } u;
        __u8 protonum;
        __u8 dir;
    } dst;
};

struct nf_conntrack_tuple_hash___pd138 {
    struct nf_conntrack_tuple___pd138 tuple;
};

struct nf_conntrack_zone___pd138 {
    __u16 id;
    __u8 dir;
};

struct nf_conn___pd138 {
    struct nf_conntrack_zone___pd138 zone;
    struct nf_conntrack_tuple_hash___pd138 tuplehash[2];
    unsigned long status;
};

/* libbpf matches a complete struct pointee to the kernel kfunc BTF. */
extern struct nf_conn___pd138 *bpf_skb_ct_lookup(struct __sk_buff *skb,
    struct bpf_sock_tuple *tuple, __u32 tuple__sz,
    struct bpf_ct_opts *opts, __u32 opts__sz) __ksym;
extern void bpf_ct_release(struct nf_conn___pd138 *ct) __ksym;

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct ct_observation);
} conntrack_obs SEC(".maps");

#define READ_TUPLE(out, ct, index) (                                          \
    BPF_CORE_READ_INTO(&(out)->source, ct, tuplehash[index].tuple.src.u3.CT_ADDRESS) || \
    BPF_CORE_READ_INTO(&(out)->dest, ct, tuplehash[index].tuple.dst.u3.CT_ADDRESS) || \
    BPF_CORE_READ_INTO(&(out)->source_port, ct, tuplehash[index].tuple.src.u.all) || \
    BPF_CORE_READ_INTO(&(out)->dest_port, ct, tuplehash[index].tuple.dst.u.all) ||   \
    BPF_CORE_READ_INTO(&(out)->family, ct, tuplehash[index].tuple.src.l3num) || \
    BPF_CORE_READ_INTO(&(out)->protocol, ct, tuplehash[index].tuple.dst.protonum) || \
    BPF_CORE_READ_INTO(&(out)->direction, ct, tuplehash[index].tuple.dst.dir))

static __always_inline void observe_conntrack(struct __sk_buff *skb,
    const packet_header *ip, __be16 source, __be16 dest, __u8 protocol
#ifdef PD138_PUBLISHED_REPLY
    , __u32 sequence
#endif
)
{
    /* The translated request's reverse tuple is the actual conntrack reply key. */
    struct bpf_sock_tuple reverse = {};
    __builtin_memcpy(&reverse.SOCK_TUPLE.saddr, &ip->daddr, sizeof(ip->daddr));
    __builtin_memcpy(&reverse.SOCK_TUPLE.daddr, &ip->saddr, sizeof(ip->saddr));
    reverse.SOCK_TUPLE.sport = dest;
    reverse.SOCK_TUPLE.dport = source;
    struct bpf_ct_opts opts = {
        .netns_id = -1, .l4proto = protocol, .ct_zone_id = 0,
        .ct_zone_dir = (1 << IP_CT_DIR_ORIGINAL) | (1 << IP_CT_DIR_REPLY),
    };
    struct ct_observation record = {};
    struct nf_conn___pd138 *ct = bpf_skb_ct_lookup(skb, &reverse, sizeof(reverse.SOCK_TUPLE),
                                                   &opts, sizeof(opts));
    record.lookup_error = opts.error;
    record.lookup_direction = opts.dir;
    if (ct) {
        record.read_failed = BPF_CORE_READ_INTO(&record.status, ct, status) ||
            BPF_CORE_READ_INTO(&record.zone, ct, zone.id) ||
            BPF_CORE_READ_INTO(&record.zone_direction, ct, zone.dir) ||
            READ_TUPLE(&record.original, ct, IP_CT_DIR_ORIGINAL) ||
            READ_TUPLE(&record.reply, ct, IP_CT_DIR_REPLY);
        bpf_ct_release(ct);
    }

    opts.ct_zone_id = 1;
    opts.error = 0;
    opts.dir = 0;
    ct = bpf_skb_ct_lookup(skb, &reverse, sizeof(reverse.SOCK_TUPLE), &opts, sizeof(opts));
    if (ct)
        bpf_ct_release(ct);
    record.other_zone_error = opts.error;
#ifdef PD138_PUBLISHED_REPLY
    reply_host(&record, sequence);
#endif
    __u32 slot = 0;
    bpf_map_update_elem(&conntrack_obs, &slot, &record, BPF_ANY);
}

#ifdef PD138_TCP
#include "tcp.bpf.h"
#ifdef PD138_PROVENANCE
#include "provenance.bpf.h"
#endif
#ifdef PD138_PUBLISHED_REPLY
#include "egress.c"
#endif
#else
SEC("tcx/egress")
int observe_veth(struct __sk_buff *skb)
{
    struct ethhdr eth;
    packet_header ip;
    struct udphdr udp;
    if (!bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth)) &&
        eth.h_proto == bpf_htons(ETHER_TYPE) && read_udp(skb, sizeof(eth), &ip, &udp) &&
        is_peer(ip.saddr) && udp.dest == bpf_htons(SERVICE)) {
        record(HOST_VETH, &ip, &udp, 0);
        observe_conntrack(skb, &ip, udp.source, udp.dest, IPPROTO_UDP);
    }
    return TCX_NEXT;
}

SEC("cgroup_skb/ingress")
int observe_recv(struct __sk_buff *skb)
{
    packet_header ip;
    struct udphdr udp;
    if (skb->protocol == bpf_htons(ETHER_TYPE) && read_udp(skb, 0, &ip, &udp) &&
        is_peer(ip.saddr) && udp.dest == bpf_htons(SERVICE))
        record(SOCKET_RECV, &ip, &udp, bpf_get_socket_cookie(skb));
    return 1;
}

SEC("cgroup_skb/egress")
int observe_send(struct __sk_buff *skb)
{
    packet_header ip;
    struct udphdr udp;
    if (skb->protocol == bpf_htons(ETHER_TYPE) && read_udp(skb, 0, &ip, &udp) &&
        is_peer(ip.daddr) && udp.source == bpf_htons(SERVICE)) {
        __u32 stage = udp.dest == bpf_htons(EXTRA) ? EXTRA_SEND : ECHO_SEND;
        record(stage, &ip, &udp, bpf_get_socket_cookie(skb));
    }
    return 1;
}

#endif

char LICENSE[] SEC("license") = "Dual MIT/GPL";
