// QEMU fixture only. Record the original endpoint before local redirection.
// The caller's cgroup and socket cookie come from the kernel.
#include <linux/bpf.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

struct origin {
    __u64 cgroup;
    __u64 netns;
    __u64 at;
    __u32 family;
    __u32 port;
    __u32 addr[4];
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __uint(key_size, sizeof(__u64));
    __uint(value_size, sizeof(struct origin));
} requested SEC(".maps");

static __always_inline int record(struct bpf_sock_addr *ctx, int v6)
{
    if (ctx->protocol != IPPROTO_TCP || ctx->user_port == bpf_htons(28139))
        return 0;
    __u64 cookie = bpf_get_socket_cookie(ctx);
    struct origin origin = {
        .cgroup = bpf_get_current_cgroup_id(),
        .netns = bpf_get_netns_cookie(ctx),
        .at = bpf_ktime_get_ns(),
        .family = ctx->user_family,
        .port = bpf_ntohs(ctx->user_port)
    };
    if (v6) {
        origin.addr[0] = ctx->user_ip6[0];
        origin.addr[1] = ctx->user_ip6[1];
        origin.addr[2] = ctx->user_ip6[2];
        origin.addr[3] = ctx->user_ip6[3];
    } else {
        origin.addr[0] = ctx->user_ip4;
    }
    if (!cookie || !origin.cgroup || !origin.netns ||
        bpf_map_update_elem(&requested,&cookie,&origin,BPF_NOEXIST))
        return 0;
    if (v6) {
        ctx->user_ip6[0] = 0;
        ctx->user_ip6[1] = 0;
        ctx->user_ip6[2] = 0;
        ctx->user_ip6[3] = bpf_htonl(1);
    } else {
        ctx->user_ip4 = bpf_htonl(0x7f000001);
    }
    ctx->user_port = bpf_htons(28139);
    return 1;
}
SEC("cgroup/connect4")
int pd139c4(struct bpf_sock_addr *ctx) { return record(ctx,0); }
SEC("cgroup/connect6")
int pd139c6(struct bpf_sock_addr *ctx) { return record(ctx,1); }
char LICENSE[] SEC("license") = "MIT";
