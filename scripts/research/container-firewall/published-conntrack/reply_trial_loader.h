/* Included only by the guest-only published reply loader. */
#include <errno.h>
#include <limits.h>
#include <sys/wait.h>
#include <time.h>

#include "reply_trial.h"

static int trial_guest(void)
{
    struct stat marker;
    if (lstat("/run/pd131", &marker) || !S_ISDIR(marker.st_mode) || marker.st_uid ||
        (marker.st_mode & 0022))
        return -1;
    int output[2];
    if (pipe(output))
        return -1;
    pid_t child = fork();
    if (!child) {
        if (dup2(output[1], STDOUT_FILENO) < 0)
            _exit(127);
        close(output[0]);
        close(output[1]);
        char *const argv[] = {"systemd-detect-virt", "--vm", NULL};
        char *const env[] = {NULL};
        execve("/usr/bin/systemd-detect-virt", argv, env);
        _exit(127);
    }
    close(output[1]);
    char name[16] = {0};
    ssize_t size = read(output[0], name, sizeof(name));
    close(output[0]);
    int status;
    return child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) &&
           !WEXITSTATUS(status) && size == 5 && !memcmp(name, "qemu\n", 5) ? 0 : -1;
}

static int trial_cgroup(const char *path, struct stat *meta)
{
    struct statfs fs;
    int fd = open(path, O_DIRECTORY | O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return -1;
    if (fstatfs(fd, &fs) || fs.f_type != CGROUP2_SUPER_MAGIC ||
        fstat(fd, meta) || meta->st_uid || (meta->st_mode & 0022)) {
        close(fd);
        return -1;
    }
    return fd;
}

static int trial_map(const struct bpf_object *object, const char *name)
{
    const struct bpf_map *map = bpf_object__find_map_by_name(object, name);
    return map ? bpf_map__fd(map) : -1;
}

static int trial_policy(const struct bpf_object *object)
{
    struct {
        __u32 bits;
        __u8 family, address[16], reserved[3];
    } ipv4 = {.bits = 8, .family = 4}, ipv6 = {.bits = 8, .family = 6}, app = {
        .bits = 40, .family = 4, .address = {172, 27, 0, 80},
    };
    __u8 deny = 0, allow = 1, actual;
    int fd = trial_map(object, "prefixes");
    if (fd < 0 || bpf_map_update_elem(fd, &ipv4, &deny, BPF_NOEXIST) ||
        bpf_map_update_elem(fd, &ipv6, &deny, BPF_NOEXIST) ||
        bpf_map_update_elem(fd, &app, &allow, BPF_NOEXIST) || bpf_map_freeze(fd))
        return -1;
    if (bpf_map_lookup_elem(fd, &ipv4, &actual) || actual ||
        bpf_map_lookup_elem(fd, &ipv6, &actual) || actual ||
        bpf_map_lookup_elem(fd, &app, &actual) || actual != 1)
        return -1;
    typeof(ipv4) previous, next;
    unsigned int entries = 0;
    while (!bpf_map_get_next_key(fd, entries ? &previous : NULL, &next)) {
        if (++entries > 3)
            return -1;
        previous = next;
    }
    return entries == 3 && errno == ENOENT ? 0 : -1;
}

static int trial_freeze_empty_array(const struct bpf_object *object, const char *name,
                                    void *value, __u32 value_size, __u32 entries)
{
    int fd = trial_map(object, name);
    struct bpf_map_info info = {0};
    __u32 size = sizeof(info);
    if (fd < 0 || bpf_obj_get_info_by_fd(fd, &info, &size) || info.type != BPF_MAP_TYPE_ARRAY ||
        info.map_flags || info.key_size != sizeof(__u32) || info.value_size != value_size ||
        info.max_entries != entries)
        return -1;
    for (__u32 key = 0; key < entries; key++) {
        if (bpf_map_lookup_elem(fd, &key, value))
            return -1;
        const unsigned char *bytes = value;
        for (__u32 i = 0; i < value_size; i++) {
            if (bytes[i])
                return -1;
        }
    }
    return bpf_map_freeze(fd);
}

static int trial_freeze_evidence(const struct bpf_object *object)
{
    int evidence = trial_map(object, "reply_evidence");
    __u32 key;
    struct event observation;
    struct request_log requests;
    struct ct_observation conntrack;
    __u64 count;
    if (evidence < 0 || !bpf_map_get_next_key(evidence, NULL, &key) || errno != ENOENT)
        return -1;
    /* Freeze userspace writes before any link can populate the maps. */
    return bpf_map_freeze(evidence) ||
           trial_freeze_empty_array(object, "observations", &observation, sizeof(observation), STAGES) ||
           trial_freeze_empty_array(object, "requests", &requests, sizeof(requests), 1) ||
           trial_freeze_empty_array(object, "conntrack_obs", &conntrack, sizeof(conntrack), 1) ||
           trial_freeze_empty_array(object, "counts", &count, sizeof(count), 8) ? -1 : 0;
}

static int trial_egress_id(const struct bpf_object *object, __u32 *program_id)
{
    const struct bpf_program *program = bpf_object__find_program_by_name(object, "pd_egress");
    __u32 map_ids[5] = {0};
    struct bpf_prog_info prog = {
        .nr_map_ids = sizeof(map_ids) / sizeof(*map_ids),
        .map_ids = (__u64)(uintptr_t)map_ids,
    };
    __u32 size = sizeof(prog);
    int fd = program ? bpf_program__fd(program) : -1;
    if (fd < 0 || bpf_obj_get_info_by_fd(fd, &prog, &size) || !prog.id ||
        prog.type != BPF_PROG_TYPE_CGROUP_SKB || prog.nr_map_ids != 5)
        return -1;
    const struct {
        const char *name;
        __u32 type, entries, flags, key, value;
    } maps[] = {
        {"prefixes", BPF_MAP_TYPE_LPM_TRIE, 258, BPF_F_NO_PREALLOC | BPF_F_RDONLY_PROG, 24, 1},
        {"counts", BPF_MAP_TYPE_ARRAY, 8, 0, sizeof(__u32), sizeof(__u64)},
        {"reply_binding", BPF_MAP_TYPE_HASH, 1, BPF_F_RDONLY_PROG, sizeof(__u32), sizeof(struct pd_reply_binding)},
        {"reply_evidence", BPF_MAP_TYPE_HASH, PD_REPLY_PHASES, 0, sizeof(__u32), sizeof(struct pd_reply_evidence)},
        {"observations", BPF_MAP_TYPE_ARRAY, STAGES, 0, sizeof(__u32), sizeof(struct event)},
    };
    for (size_t i = 0; i < sizeof(maps) / sizeof(*maps); i++) {
        struct bpf_map_info map = {0};
        size = sizeof(map);
        if (bpf_obj_get_info_by_fd(trial_map(object, maps[i].name), &map, &size) || !map.id ||
            map.type != maps[i].type || map.max_entries != maps[i].entries ||
            map.map_flags != maps[i].flags || map.key_size != maps[i].key || map.value_size != maps[i].value)
            return -1;
        size_t j = 0;
        while (j < 5 && map.id != map_ids[j])
            j++;
        if (j == 5)
            return -1;
        map_ids[j] = 0;
    }
    *program_id = prog.id;
    return fd;
}

static int trial_query(int group, __u32 query, __u32 expected)
{
    __u32 ids[2], count = 2, flags = 0;
    if (bpf_prog_query(group, BPF_CGROUP_INET_EGRESS, query, &flags, ids, &count))
        return -1;
    if (!expected)
        return count == 0 ? 0 : -1;
    return count == 1 && ids[0] == expected && (query || flags == BPF_F_ALLOW_MULTI) ? 0 : -1;
}

static int trial_group_line(int group, const char *file, const char *expected)
{
    char contents[64] = {0};
    int fd = openat(group, file, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return -1;
    ssize_t size = read(fd, contents, sizeof(contents) - 1);
    close(fd);
    return size > 0 && !strncmp(contents, expected, strlen(expected)) ? 0 : -1;
}

static int trial_empty(int group)
{
    return trial_group_line(group, "cgroup.events", "populated 0\n") ||
           trial_group_line(group, "cgroup.stat", "nr_descendants 0\n") ? -1 : 0;
}

static int trial_parent_path(const char *path)
{
    const char prefix[] = "/sys/fs/cgroup/palladium";
    if (strncmp(path, prefix, sizeof(prefix) - 1))
        return -1;
    const char *nonce = path + sizeof(prefix) - 1;
    return strspn(nonce, "0123456789abcdef") == 32 && !strcmp(nonce + 32, ".slice") ? 0 : -1;
}

static int trial_child_path(const char *parent, const char *path)
{
    size_t width = strlen(parent);
    if (strncmp(path, parent, width) || strncmp(path + width, "/libpod-", 8))
        return -1;
    const char *id = path + width + 8;
    return strspn(id, "0123456789abcdef") == 64 &&
           (!strcmp(id + 64, ".scope") || !strcmp(id + 64, ".scope/container")) ? 0 : -1;
}

static int trial_read_binding(const char *parent, struct pd_reply_binding *binding, char path[PATH_MAX])
{
    char input[PATH_MAX + 64];
    int end = 0;
    if (!fgets(input, sizeof(input), stdin) ||
        sscanf(input, "BIND %u %u %4095s%n", &binding->veth, &binding->ingress, path, &end) != 3 ||
        strcmp(input + end, "\n") || !binding->veth || !binding->ingress ||
        binding->veth > INT32_MAX || binding->ingress > INT32_MAX ||
        binding->veth == binding->ingress || trial_child_path(parent, path))
        return -1;
    return 0;
}

static int trial_arm(const struct bpf_object *object, struct pd_reply_binding *binding)
{
    struct timespec now;
    __u32 key = 0;
    int fd = trial_map(object, "reply_binding");
    if (fd < 0 || clock_gettime(CLOCK_MONOTONIC, &now))
        return -1;
    binding->deadline = (__u64)now.tv_sec * 1000000000ULL + (__u64)now.tv_nsec + PD_REPLY_WINDOW_NS;
    return bpf_map_update_elem(fd, &key, binding, BPF_NOEXIST) || bpf_map_freeze(fd) ? -1 : 0;
}

static int trial_report_status(const struct bpf_object *object)
{
    int evidence = trial_map(object, "reply_evidence"), counts = trial_map(object, "counts");
    int observations = trial_map(object, "observations");
    __u32 phases = 0;
    if (evidence < 0 || counts < 0 || observations < 0)
        return -1;
    for (__u32 key = PD_HOST_SYN; key < PD_REPLY_PHASES; key++) {
        struct pd_reply_evidence phase;
        if (!bpf_map_lookup_elem(evidence, &key, &phase))
            phases |= 1U << key;
        else if (errno != ENOENT)
            return -1;
    }
    __u32 drop_key = 0, pass_key = 1;
    __u64 dropped, passed;
    if (bpf_map_lookup_elem(counts, &drop_key, &dropped) || bpf_map_lookup_elem(counts, &pass_key, &passed))
        return -1;
    __u32 host_key = HOST_VETH, receive_key = SOCKET_RECV;
    struct event host, received;
    if (bpf_map_lookup_elem(observations, &host_key, &host) ||
        bpf_map_lookup_elem(observations, &receive_key, &received))
        return -1;
    printf("trial-status %03x %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 "\n",
           phases, (uint64_t)dropped, (uint64_t)passed,
           (uint64_t)host.count, (uint64_t)received.count);
    return phases == (1U << PD_AMBIGUOUS) - 1 ? 0 : -1;
}

static int trial_dump(const struct bpf_object *object)
{
    struct pd_reply_evidence active;
    __u32 key = PD_ACTIVE_DROP;
    int evidence = trial_map(object, "reply_evidence"), counts = trial_map(object, "counts");
    __u64 dropped, passed;
    if (evidence < 0 || counts < 0 || bpf_map_lookup_elem(evidence, &key, &active))
        return -1;
    struct pd_reply_evidence phase;
    key = PD_AMBIGUOUS;
    if (!bpf_map_lookup_elem(evidence, &key, &phase) || errno != ENOENT)
        return -1;
    for (key = PD_HOST_SYN; key < PD_ACTIVE_DROP; key++) {
        if (bpf_map_lookup_elem(evidence, &key, &phase))
            return -1;
    }
    key = 0;
    if (bpf_map_lookup_elem(counts, &key, &dropped))
        return -1;
    key = 1;
    if (bpf_map_lookup_elem(counts, &key, &passed))
        return -1;
    printf("trial 1 1 %" PRIu64 " %" PRIu64 " %" PRIu64 "\n",
           (uint64_t)active.cookie, (uint64_t)dropped, (uint64_t)passed);
    return 0;
}
