// Only look at sockets for the current user. One process walk per batch.
#include <arpa/inet.h>
#include <libproc.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct hw_query {
    unsigned char ip[16], peer[16];
    uint16_t port, remote;
    uint8_t size, udp;
    int32_t pid;
};

static int scan(int pid, struct hw_query *queries, int count) {
    int bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
    if (bytes <= 0 || bytes > 4 * 1024 * 1024) return 0;
    bytes += 32 * sizeof(struct proc_fdinfo);
    struct proc_fdinfo *fds = malloc(bytes);
    if (!fds) return 0;
    int n = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, bytes);
    int found = 0;
    for (int i = 0; i < n / (int)sizeof(*fds); ++i) {
        if (fds[i].proc_fdtype != PROX_FDTYPE_SOCKET) continue;
        struct socket_fdinfo info;
        if (proc_pidfdinfo(pid, fds[i].proc_fd, PROC_PIDFDSOCKETINFO, &info, sizeof info) != sizeof info) continue;
        const struct socket_info *s = &info.psi;
        int udp = s->soi_protocol == IPPROTO_UDP;
        if (udp ? s->soi_kind != SOCKINFO_IN : s->soi_protocol != IPPROTO_TCP || s->soi_kind != SOCKINFO_TCP) continue;
        const struct in_sockinfo *in = udp ? &s->soi_proto.pri_in : &s->soi_proto.pri_tcp.tcpsi_ini;
        unsigned port = ntohs(in->insi_lport);
        for (int j = 0; j < count; ++j) {
            struct hw_query *q = &queries[j];
            if (q->port != port || q->udp != udp || (q->pid && !udp)) continue;
            if (s->soi_family != (q->size == 4 ? AF_INET : AF_INET6)) continue;
            const void *local = q->size == 4 ? (const void *)&in->insi_laddr.ina_46.i46a_addr4 :
                                              (const void *)&in->insi_laddr.ina_6;
            static const unsigned char any[16] = {0};
            if (memcmp(q->ip, local, q->size) && !(udp && !memcmp(any, local, q->size))) continue;
            if (q->remote) {
                const void *peer = q->size == 4 ? (const void *)&in->insi_faddr.ina_46.i46a_addr4 :
                                                 (const void *)&in->insi_faddr.ina_6;
                if (q->remote != ntohs(in->insi_fport) || memcmp(q->peer, peer, q->size)) continue;
            }
            if (!q->pid) ++found;
            q->pid = q->pid && q->pid != pid ? -1 : pid;
        }
    }
    free(fds);
    return found;
}

void hw_mac_owners(struct hw_query *queries, int count, int recent) {
    int bytes = proc_listpids(PROC_UID_ONLY, getuid(), NULL, 0);
    if (bytes <= 0 || bytes > 1024 * 1024) return;
    bytes += 64 * sizeof(int);
    int *ids = malloc(bytes);
    if (!ids) return;
    int n = proc_listpids(PROC_UID_ONLY, getuid(), ids, bytes);
    int len = n / (int)sizeof(int), remaining = count, udp = 0;
    for (int j = 0; j < count; ++j) udp |= queries[j].udp;
    for (int i = 0; i < len; i++) {
        if (ids[i] == recent) {
            ids[i] = ids[0];
            ids[0] = recent;
            break;
        }
    }
    for (int i = 0; i < len && (remaining || udp); ++i) {
        if (ids[i] > 0) remaining -= scan(ids[i], queries, count);
    }
    free(ids);
}
