#ifndef PD138_REPLY_TRIAL_H
#define PD138_REPLY_TRIAL_H

#include <linux/types.h>

/* Fixed private IPv4 endpoints in the prepared no-NIC guest. */
#define PD_REPLY_PEER 0x0ad30002U
#define PD_REPLY_HOST 0x0ad30001U
#define PD_REPLY_EDGE 0xac1b0046U
#define PD_REPLY_APP 0xac1b0050U
#define PD_REPLY_PUBLIC_PORT 28150
#define PD_REPLY_EDGE_PORT 28152
#define PD_REPLY_EXTRA_PORT 28151
#define PD_REPLY_WINDOW_NS 5000000000ULL

struct pd_reply_binding {
    __u64 deadline;
    __u64 child_cgroup;
    __u32 veth;
    __u32 ingress;
};

enum pd_reply_phase {
    PD_HOST_SYN,
    PD_LISTENER_SYN,
    PD_REQUEST,
    PD_SYNACK,
    PD_CHILD,
    PD_DATA,
    PD_ECHO,
    PD_ACTIVE_DROP,
    PD_AMBIGUOUS,
    PD_REPLY_PHASES,
};

struct pd_reply_evidence {
    __u64 cookie;
    __u32 client_isn;
    __u32 server_isn;
    __u16 port;
    __u16 reserved;
    __u32 reserved_tail;
};

#endif
