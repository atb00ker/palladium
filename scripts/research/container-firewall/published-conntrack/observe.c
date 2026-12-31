/* Attaches only the ephemeral observation links used by the QEMU fixture. */
#include <arpa/inet.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/magic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "events.h"

#ifdef PD138_PUBLISHED_REPLY
#include "reply_trial_loader.h"
#define ADDRESS_FAMILY AF_INET
#define OBSERVER_OBJECT "/usr/lib/palladium/pd138-reply-trial.bpf.o"
#elif defined(PD138_IPV6)
#define ADDRESS_FAMILY AF_INET6
#define OBSERVER_OBJECT "/usr/lib/palladium/pd138-observe-ct6.bpf.o"
#elif defined(PD138_REQUEST_COOKIE)
#define ADDRESS_FAMILY AF_INET
#define OBSERVER_OBJECT "/usr/lib/palladium/pd138-observe-request-cookie.bpf.o"
#elif defined(PD138_PROVENANCE)
#define ADDRESS_FAMILY AF_INET
#define OBSERVER_OBJECT "/usr/lib/palladium/pd138-observe-provenance.bpf.o"
#elif defined(PD138_TCP)
#define ADDRESS_FAMILY AF_INET
#define OBSERVER_OBJECT "/usr/lib/palladium/pd138-observe-tcp.bpf.o"
#else
#define ADDRESS_FAMILY AF_INET
#define OBSERVER_OBJECT "/usr/lib/palladium/pd138-observe-ct.bpf.o"
#endif

static int print_tuple(const struct ct_tuple *tuple)
{
    char source[INET6_ADDRSTRLEN], dest[INET6_ADDRSTRLEN];
    if (!inet_ntop(ADDRESS_FAMILY, &tuple->source, source, sizeof(source)) ||
        !inet_ntop(ADDRESS_FAMILY, &tuple->dest, dest, sizeof(dest)))
        return -1;
    printf(" %s %u %s %u %u %u %u", source, ntohs(tuple->source_port),
           dest, ntohs(tuple->dest_port), tuple->family, tuple->protocol, tuple->direction);
    return 0;
}

static int dump_conntrack(const struct bpf_object *object)
{
    struct ct_observation record;
    __u32 slot = 0;
    const struct bpf_map *map = bpf_object__find_map_by_name(object, "conntrack_obs");
    if (!map || bpf_map__lookup_elem(map, &slot, sizeof(slot), &record, sizeof(record), 0))
        return -1;
    printf("ct %d %d %u %u %u %u %" PRIu64, record.lookup_error, record.other_zone_error,
           record.read_failed, record.lookup_direction, record.zone, record.zone_direction,
           (uint64_t)record.status);
    if (print_tuple(&record.original) || print_tuple(&record.reply))
        return -1;
    putchar('\n');
    return 0;
}

static int print_event(__u32 hook, const struct event *event)
{
    char source[INET6_ADDRSTRLEN], dest[INET6_ADDRSTRLEN];
#ifdef PD138_TCP
    if (event->count > MAX_SEGMENTS) {
        fprintf(stderr, "TCP observation overflow at hook %u\n", hook);
        return -1;
    }
    for (__u32 index = 0; index < event->count; index++) {
        const struct segment *segment = &event->segments[index];
        if (!inet_ntop(AF_INET, &segment->source, source, sizeof(source)) ||
            !inet_ntop(AF_INET, &segment->dest, dest, sizeof(dest)))
            return -1;
        printf("%u %u %" PRIu64 " %" PRIu64 " %u %s %u %s %u %u %u %u %u\n",
               hook, index, (uint64_t)segment->time_ns, (uint64_t)segment->cookie,
               segment->state, source, segment->source_port, dest, segment->dest_port,
               segment->sequence, segment->ack, segment->flags, segment->payload);
    }
#else
    if (!inet_ntop(ADDRESS_FAMILY, &event->source, source, sizeof(source)) ||
        !inet_ntop(ADDRESS_FAMILY, &event->dest, dest, sizeof(dest)))
        return -1;
    printf("%u %" PRIu64 " %" PRIu64 " %" PRIu64 " %s %u %s %u\n",
           hook, (uint64_t)event->count, (uint64_t)event->time_ns,
           (uint64_t)event->cookie, source, event->source_port, dest, event->dest_port);
#endif
    return 0;
}

#ifdef PD138_PROVENANCE
static int dump_requests(const struct bpf_object *object)
{
    const struct bpf_map *map = bpf_object__find_map_by_name(object, "requests");
    __u32 slot = 0;
    struct request_log log;
    if (!map || bpf_map__lookup_elem(map, &slot, sizeof(slot), &log, sizeof(log), 0) ||
        log.count > MAX_SEGMENTS) {
        fprintf(stderr, "Unreadable or overflowing listener request observations\n");
        return -1;
    }
    for (__u32 index = 0; index < log.count; index++) {
        const struct request_sample *sample = &log.samples[index];
        printf("request %u %u %" PRIu64 " %" PRIu64 " %" PRIu64 " %u %u"
#ifdef PD138_REQUEST_COOKIE
               " %" PRIu64
#endif
               "\n",
               sample->handoff, sample->kind, (uint64_t)sample->time_ns, (uint64_t)sample->listener,
               (uint64_t)sample->child, sample->client_isn, sample->server_isn
#ifdef PD138_REQUEST_COOKIE
               , (uint64_t)sample->request_cookie
#endif
        );
    }
    return 0;
}
#endif

int main(int argc, char **argv)
{
#ifndef PD138_PUBLISHED_REPLY
    char *end;
#endif
    const char *names[] = {
        "observe_veth", "observe_recv",
#ifndef PD138_PUBLISHED_REPLY
        "observe_send",
#endif
#ifdef PD138_PROVENANCE
        "trace_synack", "trace_handoff",
#endif
    };
    struct bpf_link *links[sizeof(names) / sizeof(*names)] = {0};
    int result = 1;

#ifdef PD138_PUBLISHED_REPLY
    enum { TRACE_FIRST = 2 };
    struct pd_reply_binding binding = {0};
    struct stat parent_meta, child_meta;
    char child[PATH_MAX];
    __u32 guard_id = 0;
    if (argc != 2 || getuid() || geteuid() || trial_parent_path(argv[1]))
        return 2;
    alarm(45);
    if (trial_guest()) {
        fprintf(stderr, "Use the prepared disposable QEMU guest\n");
        return 2;
    }
    int parent = trial_cgroup(argv[1], &parent_meta);
    if (parent < 0)
        return 1;
    int group = -1;
    long ifindex;
#else
#ifdef PD138_PROVENANCE
    enum { TRACE_FIRST = 3 };
#endif
    if (argc != 3 || getuid() || geteuid())
        return 2;
    long ifindex = strtol(argv[1], &end, 10);
    if (*end || ifindex <= 0 || ifindex > INT32_MAX)
        return 2;
    alarm(45);
    int group = open(argv[2], O_DIRECTORY | O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (group < 0) {
        perror("open exact workload cgroup");
        return 1;
    }
    struct statfs fs;
    struct stat meta;
    if (fstatfs(group, &fs) || fs.f_type != CGROUP2_SUPER_MAGIC ||
        fstat(group, &meta) || meta.st_uid != 0) {
        fprintf(stderr, "Expected the rootful cgroup v2 child\n");
        close(group);
        return 1;
    }
#endif

    struct bpf_object *object = bpf_object__open_file(OBSERVER_OBJECT, NULL);
    if (!object || bpf_object__load(object)) {
        fprintf(stderr, "Could not load the passive TCX and cgroup observer\n");
        goto out;
    }
#ifdef PD138_PUBLISHED_REPLY
    int guard = trial_egress_id(object, &guard_id);
    if (guard < 0 || trial_policy(object) || trial_freeze_evidence(object) ||
        trial_empty(parent) || trial_query(parent, 0, 0) ||
        bpf_prog_attach(guard, parent, BPF_CGROUP_INET_EGRESS, BPF_F_ALLOW_MULTI) ||
        trial_query(parent, 0, guard_id) || trial_query(parent, BPF_F_QUERY_EFFECTIVE, guard_id)) {
        fprintf(stderr, "Could not install the sole reply-trial guard on an empty parent\n");
        goto out;
    }
    /* The direct attachment survives this loader and expires to ordinary policy. */
    printf("GUARDED %u\n", guard_id);
    fflush(stdout);
    if (trial_read_binding(argv[1], &binding, child))
        goto out;
    group = trial_cgroup(child, &child_meta);
    if (group < 0 || child_meta.st_dev != parent_meta.st_dev || trial_query(parent, 0, guard_id) ||
        trial_query(group, BPF_F_QUERY_EFFECTIVE, guard_id)) {
        fprintf(stderr, "The exact child does not have the sole reply-trial egress guard\n");
        goto out;
    }
    binding.child_cgroup = child_meta.st_ino;
    ifindex = binding.veth;
#endif
    for (size_t i = 0; i < sizeof(names) / sizeof(*names); i++) {
        struct bpf_program *program = bpf_object__find_program_by_name(object, names[i]);
        if (!program)
            goto out;
        __u32 expected = i == 0 ? BPF_LINK_TYPE_TCX : BPF_LINK_TYPE_CGROUP;
#ifdef PD138_PROVENANCE
        if (i >= TRACE_FIRST) {
            expected = BPF_LINK_TYPE_TRACING;
            links[i] = bpf_program__attach_trace(program);
        } else
#endif
        {
            links[i] = i == 0 ? bpf_program__attach_tcx(program, ifindex, NULL) :
                                bpf_program__attach_cgroup(program, group);
        }
        if (!links[i]) {
            perror(names[i]);
            goto out;
        }
        struct bpf_link_info info = {0};
        __u32 size = sizeof(info);
        if (bpf_link_get_info_by_fd(bpf_link__fd(links[i]), &info, &size) ||
            info.type != expected ||
            (expected == BPF_LINK_TYPE_TRACING && info.tracing.attach_type != BPF_TRACE_FENTRY)) {
            fprintf(stderr, "Expected an ephemeral BPF link for %s\n", names[i]);
            goto out;
        }
#ifdef PD138_PUBLISHED_REPLY
        if ((i == 0 && (info.tcx.ifindex != binding.veth || info.tcx.attach_type != BPF_TCX_EGRESS)) ||
            (i == 1 && (info.cgroup.cgroup_id != binding.child_cgroup ||
                        info.cgroup.attach_type != BPF_CGROUP_INET_INGRESS)))
            goto out;
#endif
    }

    char request[16];
#ifdef PD138_PUBLISHED_REPLY
    if (trial_arm(object, &binding))
        goto out;
#endif
    puts("READY");
    fflush(stdout);
    if (!fgets(request, sizeof(request), stdin) || strcmp(request, "READ\n"))
        goto out;
#ifdef PD138_PUBLISHED_REPLY
    if (trial_report_status(object))
        goto out;
#endif
    const struct bpf_map *map = bpf_object__find_map_by_name(object, "observations");
    for (__u32 i = 0; i < STAGES; i++) {
        struct event event;
        if (!map || bpf_map__lookup_elem(map, &i, sizeof(i), &event, sizeof(event), 0) ||
            print_event(i, &event))
            goto out;
    }
    if (dump_conntrack(object))
        goto out;
#ifdef PD138_PROVENANCE
    if (dump_requests(object))
        goto out;
#endif
#ifdef PD138_PUBLISHED_REPLY
    if (trial_query(parent, 0, guard_id) || trial_query(group, BPF_F_QUERY_EFFECTIVE, guard_id) ||
        trial_dump(object))
        goto out;
#endif
    result = 0;
out:
    for (size_t i = 0; i < sizeof(links) / sizeof(*links); i++)
        bpf_link__destroy(links[i]);
    bpf_object__close(object);
#ifdef PD138_PUBLISHED_REPLY
    close(parent);
    if (group >= 0)
        close(group);
#else
    close(group);
#endif
    return result;
}
