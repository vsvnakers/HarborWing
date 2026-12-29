// Short-lived privileged helper. No configuration, node data or traffic is read here.
#include <sys/socket.h>
#include <sys/kern_control.h>
#include <sys/sys_domain.h>
#include <sys/ioctl.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <net/if.h>
#include <net/if_utun.h>
#include <err.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void run(char **argv) {
    pid_t pid;
    int status;
    char *env[] = {"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", NULL};
    if (posix_spawn(&pid, argv[0], NULL, NULL, argv, env) ||
        waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status))
        errx(1, "%s failed", argv[0]);
}

static int open_socket(int family, int type, int protocol) {
    int fd = socket(family, type, protocol);
    if (fd < 0 || fcntl(fd, F_SETFD, FD_CLOEXEC) < 0)
        err(1, "socket");
    return fd;
}

static void send_device(int peer, int fd, char *name) {
    struct iovec data = {.iov_base = name, .iov_len = strlen(name)};
    union {
        struct cmsghdr alignment;
        char bytes[CMSG_SPACE(sizeof(int))];
    } control = {0};
    struct msghdr message = {.msg_iov = &data, .msg_iovlen = 1,
        .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes)};
    struct cmsghdr *header = CMSG_FIRSTHDR(&message);
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(header), &fd, sizeof(fd));
    if (sendmsg(peer, &message, 0) != (ssize_t)data.iov_len)
        err(1, "send device");
}

int main(int argc, char **argv) {
    if (argc != 3 || geteuid() != 0)
        errx(1, "HarborWing requires administrator authorization");
    alarm(25);
    struct sockaddr_un address = {.sun_family = AF_UNIX, .sun_len = sizeof(address)};
    if (strlcpy(address.sun_path, argv[1], sizeof(address.sun_path)) >= sizeof(address.sun_path))
        errx(1, "invalid socket path");
    int peer = open_socket(AF_UNIX, SOCK_STREAM, 0);
    if (connect(peer, (struct sockaddr *)&address, sizeof(address)))
        err(1, "connect to app");
    uid_t owner;
    gid_t group;
    if (getpeereid(peer, &owner, &group) || !owner || owner != strtoul(argv[2], NULL, 10))
        errx(1, "unexpected app owner");

    int fd = open_socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    struct ctl_info info = {.ctl_name = UTUN_CONTROL_NAME};
    if (ioctl(fd, CTLIOCGINFO, &info))
        err(1, "utun control");
    struct sockaddr_ctl ctl = {.sc_len = sizeof(ctl), .sc_family = AF_SYSTEM,
        .ss_sysaddr = AF_SYS_CONTROL, .sc_id = info.ctl_id};
    if (connect(fd, (struct sockaddr *)&ctl, sizeof(ctl)))
        err(1, "create utun");
    char name[IFNAMSIZ] = {0};
    socklen_t length = sizeof(name);
    if (getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, name, &length))
        err(1, "utun name");
    run((char *[]){"/sbin/ifconfig", name, "inet", "172.19.0.1", "172.19.0.2",
                   "netmask", "255.255.255.252", "mtu", "1500", "up", NULL});
    run((char *[]){"/sbin/ifconfig", name, "inet6", "fdfe:dcba:9876::1",
                   "prefixlen", "126", "alias", NULL});
    send_device(peer, fd, name);
    // The app acknowledges only after the core owns the descriptor and is ready.
    char ready;
    if (read(peer, &ready, 1) != 1 || ready != 'R')
        return 1;
    // Routes are interface-scoped in lifetime. Closing the last utun descriptor
    // removes the interface and its routes, even if the app or core crashes.
    // Leave the all-zero addresses available for Darwin's scoped default
    // route lookup. A blanket 0/1 or ::/1 breaks IP_BOUND_IF on the uplink.
    for (int bits = 1; bits <= 8; bits++) {
        char prefix4[32], prefix6[32];
        unsigned first = 256u >> bits;
        snprintf(prefix4, sizeof(prefix4), "%u.0.0.0/%d", first, bits);
        snprintf(prefix6, sizeof(prefix6), "%x::/%d", first << 8, bits);
        run((char *[]){"/sbin/route", "-n", "add", "-inet", "-net", prefix4, "-interface", name, NULL});
        run((char *[]){"/sbin/route", "-n", "add", "-inet6", "-net", prefix6, "-interface", name, NULL});
    }
    close(fd);
    return 0;
}
