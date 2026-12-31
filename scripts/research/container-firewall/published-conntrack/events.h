#ifndef PD138_EVENTS_H
#define PD138_EVENTS_H

#include <linux/types.h>

#if defined(PD138_REQUEST_COOKIE) && (!defined(PD138_TCP) || !defined(PD138_PROVENANCE))
#error "Request cookies require IPv4 TCP provenance"
#endif

#ifdef PD138_IPV6
#include <linux/in6.h>
typedef struct in6_addr packet_address;
#else
typedef __be32 packet_address;
#endif

#ifdef PD138_TCP
#ifdef PD138_IPV6
#error "The TCP trial is IPv4 only"
#endif
enum stage { HOST_VETH, SOCKET_RECV, SOCKET_SEND, STAGES };
enum { MAX_SEGMENTS = 16 };

#ifdef PD138_PROVENANCE
struct request_sample {
    __u64 time_ns;
    __u64 listener;
    __u64 child;
    __u32 client_isn;
    __u32 server_isn;
    __u32 handoff;
    __u32 kind;
#ifdef PD138_REQUEST_COOKIE
    __u64 request_cookie;
#endif
};

struct request_log {
    __u64 count;
    struct request_sample samples[MAX_SEGMENTS];
};
#endif

struct segment {
    __u64 time_ns;
    __u64 cookie;
    __be32 source;
    __be32 dest;
    __u32 sequence;
    __u32 ack;
    __u32 state;
    __u16 source_port;
    __u16 dest_port;
    __u16 payload;
    __u8 flags;
};

struct event {
    __u64 count;
    struct segment segments[MAX_SEGMENTS];
};
#else
enum stage { HOST_VETH, SOCKET_RECV, ECHO_SEND, EXTRA_SEND, STAGES };

struct event {
    __u64 count;
    __u64 time_ns;
    __u64 cookie;
    packet_address source;
    packet_address dest;
    __u16 source_port;
    __u16 dest_port;
};
#endif

struct ct_tuple {
    packet_address source;
    packet_address dest;
    __be16 source_port;
    __be16 dest_port;
    __u16 family;
    __u8 protocol;
    __u8 direction;
};

struct ct_observation {
    __u64 status;
    struct ct_tuple original;
    struct ct_tuple reply;
    __s32 lookup_error;
    __s32 other_zone_error;
    __u16 zone;
    __u8 zone_direction;
    __u8 lookup_direction;
    __u8 read_failed;
};

#endif
