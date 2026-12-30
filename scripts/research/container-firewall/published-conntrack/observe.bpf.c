/* Disposable QEMU observation. The three hooks leave packet verdicts unchanged. */
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include <bpf/bpf_core_read.h>
#include <linux/netfilter/nf_conntrack_common.h>
#include <linux/netfilter/nf_conntrack_tuple_common.h>

#include "events.h"

#define EXTERNAL bpf_htonl(0x0ad30002) /* 10.211.0.2 in the published fixture */
#define SERVICE 28152
#define EXTRA 28151

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, STAGES);
    __type(key, __u32);
    __type(value, struct event);
} observations SEC(".maps");

static __always_inline int udp4(struct __sk_buff *skb, __u32 offset,
                               struct iphdr *ip, struct udphdr *udp)
{
    return !bpf_skb_load_bytes(skb, offset, ip, sizeof(*ip)) &&
           ip->version == 4 && ip->ihl == 5 && ip->protocol == IPPROTO_UDP &&
           !(ip->frag_off & bpf_htons(0x3fff)) &&
           !bpf_skb_load_bytes(skb, offset + sizeof(*ip), udp, sizeof(*udp));
}

static __always_inline void record(__u32 stage, const struct iphdr *ip,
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
union nf_inet_addr___pd138 { __be32 ip; };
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
    BPF_CORE_READ_INTO(&(out)->source, ct, tuplehash[index].tuple.src.u3.ip) || \
    BPF_CORE_READ_INTO(&(out)->dest, ct, tuplehash[index].tuple.dst.u3.ip) ||   \
    BPF_CORE_READ_INTO(&(out)->source_port, ct, tuplehash[index].tuple.src.u.all) || \
    BPF_CORE_READ_INTO(&(out)->dest_port, ct, tuplehash[index].tuple.dst.u.all) ||   \
    BPF_CORE_READ_INTO(&(out)->family, ct, tuplehash[index].tuple.src.l3num) || \
    BPF_CORE_READ_INTO(&(out)->protocol, ct, tuplehash[index].tuple.dst.protonum) || \
    BPF_CORE_READ_INTO(&(out)->direction, ct, tuplehash[index].tuple.dst.dir))

static __always_inline void observe_conntrack(struct __sk_buff *skb,
    const struct iphdr *ip, const struct udphdr *udp)
{
    /* The translated request's reverse tuple is the actual conntrack reply key. */
    struct bpf_sock_tuple reverse = { .ipv4 = {
        .saddr = ip->daddr, .daddr = ip->saddr,
        .sport = udp->dest, .dport = udp->source,
    } };
    struct bpf_ct_opts opts = {
        .netns_id = -1, .l4proto = IPPROTO_UDP, .ct_zone_id = 0,
        .ct_zone_dir = (1 << IP_CT_DIR_ORIGINAL) | (1 << IP_CT_DIR_REPLY),
    };
    struct ct_observation record = {};
    struct nf_conn___pd138 *ct = bpf_skb_ct_lookup(skb, &reverse, sizeof(reverse.ipv4),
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
    ct = bpf_skb_ct_lookup(skb, &reverse, sizeof(reverse.ipv4), &opts, sizeof(opts));
    if (ct)
        bpf_ct_release(ct);
    record.other_zone_error = opts.error;
    __u32 slot = 0;
    bpf_map_update_elem(&conntrack_obs, &slot, &record, BPF_ANY);
}


SEC("tcx/egress")
int observe_veth(struct __sk_buff *skb)
{
    struct ethhdr eth;
    struct iphdr ip;
    struct udphdr udp;
    if (!bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth)) &&
        eth.h_proto == bpf_htons(ETH_P_IP) && udp4(skb, sizeof(eth), &ip, &udp) &&
        ip.saddr == EXTERNAL && udp.dest == bpf_htons(SERVICE)) {
        record(HOST_VETH, &ip, &udp, 0);
        observe_conntrack(skb, &ip, &udp);
    }
    return TCX_NEXT;
}

SEC("cgroup_skb/ingress")
int observe_recv(struct __sk_buff *skb)
{
    struct iphdr ip;
    struct udphdr udp;
    if (skb->protocol == bpf_htons(ETH_P_IP) && udp4(skb, 0, &ip, &udp) &&
        ip.saddr == EXTERNAL && udp.dest == bpf_htons(SERVICE))
        record(SOCKET_RECV, &ip, &udp, bpf_get_socket_cookie(skb));
    return 1;
}

SEC("cgroup_skb/egress")
int observe_send(struct __sk_buff *skb)
{
    struct iphdr ip;
    struct udphdr udp;
    if (skb->protocol == bpf_htons(ETH_P_IP) && udp4(skb, 0, &ip, &udp) &&
        ip.daddr == EXTERNAL && udp.source == bpf_htons(SERVICE)) {
        __u32 stage = udp.dest == bpf_htons(EXTRA) ? EXTRA_SEND : ECHO_SEND;
        record(stage, &ip, &udp, bpf_get_socket_cookie(skb));
    }
    return 1;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
