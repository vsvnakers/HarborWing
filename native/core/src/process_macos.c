// Use the SDK's actual socket_fdinfo layout. Only consider this user's processes.
#include <arpa/inet.h>
#include <libproc.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int owns(int pid, const unsigned char *ip, int size, int port, int remote, int udp) {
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
        if (s->soi_family != (size == 4 ? AF_INET : AF_INET6)) continue;
        if (s->soi_protocol != (udp ? IPPROTO_UDP : IPPROTO_TCP)) continue;
        if (s->soi_kind != (udp ? SOCKINFO_IN : SOCKINFO_TCP)) continue;
        const struct in_sockinfo *in = udp ? &s->soi_proto.pri_in : &s->soi_proto.pri_tcp.tcpsi_ini;
        if (ntohs(in->insi_lport) != port || (remote && ntohs(in->insi_fport) != remote)) continue;
        const void *local = size == 4 ? (const void *)&in->insi_laddr.ina_46.i46a_addr4 :
                                      (const void *)&in->insi_laddr.ina_6;
        static const unsigned char any[16] = {0};
        if (!memcmp(ip, local, size) || (udp && !memcmp(any, local, size))) {
            found = 1;
            break;
        }
    }
    free(fds);
    return found;
}

int hw_mac_owner(const unsigned char *ip, int size, int port, int remote, int udp,
                 int recent, char *path, int capacity) {
    int bytes = proc_listpids(PROC_UID_ONLY, getuid(), NULL, 0);
    if (bytes <= 0 || bytes > 1024 * 1024) return 0;
    bytes += 64 * sizeof(int);
    int *ids = malloc(bytes);
    if (!ids) return 0;
    int n = proc_listpids(PROC_UID_ONLY, getuid(), ids, bytes);
    int count = n / (int)sizeof(int);
    for (int i = 0; i < count; i++) {
        if (ids[i] == recent) {
            ids[i] = ids[0];
            ids[0] = recent;
            break;
        }
    }
    int result = 0;
    for (int i = 0; i < count; ++i) {
        int pid = ids[i];
        if (pid > 0 && owns(pid, ip, size, port, remote, udp) && proc_pidpath(pid, path, capacity) > 0) {
            result = pid;
            break;
        }
    }
    free(ids);
    return result;
}
