#ifndef PD138_EVENTS_H
#define PD138_EVENTS_H

#include <linux/types.h>

#ifdef PD138_IPV6
#include <linux/in6.h>
typedef struct in6_addr packet_address;
#else
typedef __be32 packet_address;
#endif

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
