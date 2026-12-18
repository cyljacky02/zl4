// io_uring probes for issue 149 (council panelist "opus"). Raw syscalls, no
// liburing. Run as root in the VIP topology that opus-uring-probe.sh builds.
//
// Probe 1 (layout): multishot recvmsg with provided buffers on a wildcard
//   socket with IP_PKTINFO (v4) or IPV6_RECVPKTINFO (+IP_PKTINFO) on [::],
//   for several reserved controllen values: what io_uring_recvmsg_out says,
//   where the payload starts, MSG_CTRUNC.
// Probe 2 (lifetime): IORING_OP_SENDMSG with an IP_PKTINFO source on the
//   wildcard socket, held back by a full send buffer so that some sends are
//   retried by poll. After the submitting io_uring_enter returns, every msghdr
//   and iovec is scribbled over and the one shared cmsg's source address is
//   changed from .100 to .1. The client reports which source each datagram
//   came from and whether its payload is intact.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/io_uring.h>
#include <netinet/in.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <fcntl.h>
#include <unistd.h>

#define PORT 5400

struct ring {
    int fd;
    unsigned *sq_head, *sq_tail, *sq_mask, *sq_array;
    unsigned *cq_head, *cq_tail, *cq_mask;
    struct io_uring_sqe *sqes;
    struct io_uring_cqe *cqes;
    unsigned flags;
};

static int ring_init(struct ring *r, unsigned entries, unsigned flags) {
    struct io_uring_params p;
    memset(&p, 0, sizeof p);
    p.flags = flags;
    r->fd = syscall(__NR_io_uring_setup, entries, &p);
    if (r->fd < 0) { perror("io_uring_setup"); return -1; }
    r->flags = flags;
    size_t sqsz = p.sq_off.array + p.sq_entries * sizeof(unsigned);
    size_t cqsz = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
    if (cqsz > sqsz) sqsz = cqsz;
    char *sq = mmap(0, sqsz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, r->fd, IORING_OFF_SQ_RING);
    char *cq = sq;
    r->sq_head = (unsigned *)(sq + p.sq_off.head);
    r->sq_tail = (unsigned *)(sq + p.sq_off.tail);
    r->sq_mask = (unsigned *)(sq + p.sq_off.ring_mask);
    r->sq_array = (unsigned *)(sq + p.sq_off.array);
    r->cq_head = (unsigned *)(cq + p.cq_off.head);
    r->cq_tail = (unsigned *)(cq + p.cq_off.tail);
    r->cq_mask = (unsigned *)(cq + p.cq_off.ring_mask);
    r->cqes = (struct io_uring_cqe *)(cq + p.cq_off.cqes);
    r->sqes = mmap(0, p.sq_entries * sizeof(struct io_uring_sqe), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, r->fd, IORING_OFF_SQES);
    return 0;
}

static struct io_uring_sqe *get_sqe(struct ring *r) {
    unsigned tail = *r->sq_tail;
    unsigned idx = tail & *r->sq_mask;
    struct io_uring_sqe *s = &r->sqes[idx];
    memset(s, 0, sizeof *s);
    r->sq_array[idx] = idx;
    __atomic_store_n(r->sq_tail, tail + 1, __ATOMIC_RELEASE);
    return s;
}

static int enter(struct ring *r, unsigned submit, unsigned wait) {
    // Never block: GETEVENTS with min_complete 0 runs deferred task work.
    (void)wait;
    int ret = syscall(__NR_io_uring_enter, r->fd, submit, 0, IORING_ENTER_GETEVENTS, NULL, 0);
    if (ret < 0) perror("io_uring_enter");
    return ret;
}

static int reap(struct ring *r, struct io_uring_cqe *out, int max) {
    int n = 0;
    unsigned head = *r->cq_head;
    while (n < max && head != __atomic_load_n(r->cq_tail, __ATOMIC_ACQUIRE)) {
        out[n++] = r->cqes[head & *r->cq_mask];
        head++;
    }
    __atomic_store_n(r->cq_head, head, __ATOMIC_RELEASE);
    return n;
}

static int wildcard(int family, int v4info, int v6info, int port) {
    int s = socket(family, SOCK_DGRAM | SOCK_NONBLOCK, 0), one = 1, zero = 0;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (family == AF_INET6) setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof zero);
    if (v4info) setsockopt(s, IPPROTO_IP, IP_PKTINFO, &one, sizeof one);
    if (v6info) setsockopt(s, IPPROTO_IPV6, IPV6_RECVPKTINFO, &one, sizeof one);
    if (family == AF_INET) {
        struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
        if (bind(s, (void *)&a, sizeof a)) perror("bind");
    } else {
        struct sockaddr_in6 a = {.sin6_family = AF_INET6, .sin6_port = htons(port)};
        if (bind(s, (void *)&a, sizeof a)) perror("bind6");
    }
    return s;
}

// The client lives in netns zc.
static int client_socket(int family) {
    int home = open("/proc/self/ns/net", O_RDONLY);
    int ns = open("/var/run/netns/zc", O_RDONLY);
    setns(ns, CLONE_NEWNET);
    int c = socket(family, SOCK_DGRAM, 0);
    setns(home, CLONE_NEWNET);
    close(ns); close(home);
    return c;
}

#define NBUF 16
#define BSZ 2048

static int next_port = 5500;
static void probe_layout(int family, int v4info, int v6info, const char *dst, unsigned controllen, unsigned ring_flags) {
    int port = next_port++;  // a closed socket lives on while a multishot receive holds it
    struct ring r;
    if (ring_init(&r, 64, ring_flags)) return;
    // provided buffer ring, group 1
    size_t brsz = NBUF * sizeof(struct io_uring_buf);
    struct io_uring_buf_ring *br = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    char *bufs = mmap(0, NBUF * BSZ, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    (void)brsz;
    struct io_uring_buf_reg reg = {.ring_addr = (unsigned long)br, .ring_entries = NBUF, .bgid = 1};
    if (syscall(__NR_io_uring_register, r.fd, IORING_REGISTER_PBUF_RING, &reg, 1)) { perror("register pbuf"); return; }
    for (int i = 0; i < NBUF; i++) {
        br->bufs[i].addr = (unsigned long)(bufs + i * BSZ);
        br->bufs[i].len = BSZ;
        br->bufs[i].bid = i;
    }
    __atomic_store_n(&br->tail, NBUF, __ATOMIC_RELEASE);

    int s = wildcard(family, v4info, v6info, port);
    static struct msghdr tmpl;
    memset(&tmpl, 0, sizeof tmpl);
    tmpl.msg_namelen = sizeof(struct sockaddr_in6);  // zl4 reserves 28 on every listener
    tmpl.msg_controllen = controllen;
    struct io_uring_sqe *sqe = get_sqe(&r);
    sqe->opcode = IORING_OP_RECVMSG;
    sqe->fd = s;
    sqe->addr = (unsigned long)&tmpl;
    sqe->len = 1;
    sqe->ioprio = IORING_RECV_MULTISHOT;
    sqe->flags = IOSQE_BUFFER_SELECT;
    sqe->buf_group = 1;
    sqe->user_data = 1;
    enter(&r, 1, 0);

    int cfam = strchr(dst, ':') ? AF_INET6 : AF_INET;
    int c = client_socket(cfam);
    const char *payload = "PAYLOAD";
    if (cfam == AF_INET) {
        struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
        inet_pton(AF_INET, dst, &a.sin_addr);
        sendto(c, payload, 7, 0, (void *)&a, sizeof a);
    } else {
        struct sockaddr_in6 a = {.sin6_family = AF_INET6, .sin6_port = htons(port)};
        inet_pton(AF_INET6, dst, &a.sin6_addr);
        sendto(c, payload, 7, 0, (void *)&a, sizeof a);
    }
    struct io_uring_cqe cq[8];
    int n = 0;
    for (int t = 0; t < 100 && n == 0; t++) { usleep(10000); enter(&r, 0, 1); n = reap(&r, cq, 8); }
    if (n == 0) {
        char tmp[64]; struct sockaddr_in6 from; socklen_t fl = sizeof from;
        ssize_t got = recvfrom(s, tmp, sizeof tmp, 0, (void *)&from, &fl);
        printf("layout: %s v4info=%d v6info=%d dst=%s controllen=%u: no completion within 1 s; plain recvfrom on the socket then: %zd (%s)\n", family == AF_INET ? "0.0.0.0" : "[::]", v4info, v6info, dst, controllen, got, got < 0 ? strerror(errno) : "datagram was queued");
    }
    for (int i = 0; i < n; i++) {
        if (cq[i].res < 0) { printf("layout: %s opts v4info=%d v6info=%d dst=%s controllen=%u: res=%d (%s)\n", family == AF_INET ? "0.0.0.0" : "[::]", v4info, v6info, dst, controllen, cq[i].res, strerror(-cq[i].res)); continue; }
        int bid = cq[i].flags >> IORING_CQE_BUFFER_SHIFT;
        char *b = bufs + bid * BSZ;
        struct io_uring_recvmsg_out *o = (void *)b;
        size_t payload_off = sizeof *o + tmpl.msg_namelen + controllen;
        char desc[256] = "";
        struct msghdr fake = {.msg_control = b + sizeof *o + tmpl.msg_namelen, .msg_controllen = o->controllen};
        for (struct cmsghdr *cm = CMSG_FIRSTHDR(&fake); cm; cm = CMSG_NXTHDR(&fake, cm)) {
            char a1[64] = "", a2[64] = "";
            if (cm->cmsg_level == IPPROTO_IP && cm->cmsg_type == IP_PKTINFO && cm->cmsg_len >= CMSG_LEN(sizeof(struct in_pktinfo))) {
                struct in_pktinfo pi; memcpy(&pi, CMSG_DATA(cm), sizeof pi);
                inet_ntop(AF_INET, &pi.ipi_spec_dst, a1, sizeof a1);
                inet_ntop(AF_INET, &pi.ipi_addr, a2, sizeof a2);
                snprintf(desc + strlen(desc), sizeof desc - strlen(desc), "[IP_PKTINFO len=%zu if=%d spec_dst=%s addr=%s] ", (size_t)cm->cmsg_len, pi.ipi_ifindex, a1, a2);
            } else if (cm->cmsg_level == IPPROTO_IPV6 && cm->cmsg_type == IPV6_PKTINFO && cm->cmsg_len >= CMSG_LEN(sizeof(struct in6_pktinfo))) {
                struct in6_pktinfo pi; memcpy(&pi, CMSG_DATA(cm), sizeof pi);
                inet_ntop(AF_INET6, &pi.ipi6_addr, a1, sizeof a1);
                snprintf(desc + strlen(desc), sizeof desc - strlen(desc), "[IPV6_PKTINFO len=%zu if=%d addr=%s] ", (size_t)cm->cmsg_len, pi.ipi6_ifindex, a1);
            } else {
                snprintf(desc + strlen(desc), sizeof desc - strlen(desc), "[level=%d type=%d len=%zu] ", cm->cmsg_level, cm->cmsg_type, (size_t)cm->cmsg_len);
            }
        }
        printf("layout: %s v4info=%d v6info=%d dst=%-12s reserved controllen=%2u: res=%d namelen=%u controllen=%u payloadlen=%u flags=%s%s payload@%zu=\"%.*s\" cmsgs=%s\n",
               family == AF_INET ? "0.0.0.0" : "[::]", v4info, v6info, dst, controllen, cq[i].res, o->namelen, o->controllen, o->payloadlen,
               (o->flags & MSG_CTRUNC) ? "MSG_CTRUNC" : "0", (o->flags & MSG_TRUNC) ? "|MSG_TRUNC" : "",
               payload_off, (int)o->payloadlen, b + payload_off, desc);
    }
    close(c); close(s); close(r.fd);
}

// Probe 2 ------------------------------------------------------------------

#define NSEND 24
static struct msghdr mh[NSEND];
static struct iovec iov[NSEND];
static char payloads[NSEND][1200];
static struct sockaddr_in dest;
static union { struct cmsghdr h; char b[CMSG_SPACE(sizeof(struct in_pktinfo))]; } ctl;

static void probe_lifetime(unsigned ring_flags, int mode) {
    // mode 0: SENDMSG + IP_PKTINFO; 1: SEND with address (today's reply); 2: SENDMSG + MSG_DONTWAIT
    static int lport = 5600; int port = lport++;
    printf("lifetime: mode %s\n", mode == 0 ? "SENDMSG+IP_PKTINFO" : mode == 1 ? "SEND with address (zl4 today)" : "SENDMSG+IP_PKTINFO+MSG_DONTWAIT");
    struct ring r;
    if (ring_init(&r, 64, ring_flags)) return;
    int s = wildcard(AF_INET, 1, 0, port);
    int small = 4096;
    setsockopt(s, SOL_SOCKET, SO_SNDBUF, &small, sizeof small);
    int c = client_socket(AF_INET);
    struct sockaddr_in ca = {.sin_family = AF_INET, .sin_port = htons(port + 100)};
    inet_pton(AF_INET, "10.9.0.2", &ca.sin_addr);
    // bind the client in its namespace: bind does not care which ns we are in now
    if (bind(c, (void *)&ca, sizeof ca)) perror("client bind");
    dest = ca;

    struct cmsghdr *cm = &ctl.h;
    cm->cmsg_level = IPPROTO_IP; cm->cmsg_type = IP_PKTINFO; cm->cmsg_len = CMSG_LEN(sizeof(struct in_pktinfo));
    struct in_pktinfo pi = {0};
    inet_pton(AF_INET, "10.9.0.100", &pi.ipi_spec_dst);
    memcpy(CMSG_DATA(cm), &pi, sizeof pi);

    for (int i = 0; i < NSEND; i++) {
        memset(payloads[i], 'a' + (i % 26), sizeof payloads[i]);
        snprintf(payloads[i], 16, "dgram-%02d", i);
        iov[i].iov_base = payloads[i];
        iov[i].iov_len = sizeof payloads[i];
        mh[i].msg_name = &dest; mh[i].msg_namelen = sizeof dest;
        mh[i].msg_iov = &iov[i]; mh[i].msg_iovlen = 1;
        mh[i].msg_control = ctl.b; mh[i].msg_controllen = sizeof ctl.b;
        struct io_uring_sqe *sqe = get_sqe(&r);
        if (mode == 1) {
            sqe->opcode = IORING_OP_SEND;
            sqe->fd = s;
            sqe->addr = (unsigned long)payloads[i];
            sqe->len = sizeof payloads[i];
            sqe->addr2 = (unsigned long)&dest;
            sqe->addr_len = sizeof dest;
        } else {
            sqe->opcode = IORING_OP_SENDMSG;
            sqe->fd = s;
            sqe->addr = (unsigned long)&mh[i];
            sqe->len = 1;
            if (mode == 2) sqe->msg_flags = MSG_DONTWAIT;
        }
        sqe->user_data = 100 + i;
    }
    int sub = enter(&r, NSEND, 0);
    // The submitting enter has returned: scribble over what the kernel was
    // given by pointer, except the payload bytes and the control data.
    for (int i = 0; i < NSEND; i++) {
        memset(&mh[i], 0xA5, sizeof mh[i]);
        memset(&iov[i], 0x5A, sizeof iov[i]);
    }
    memset(&dest, 0, sizeof dest);
    inet_pton(AF_INET, "10.9.0.1", &pi.ipi_spec_dst);
    memcpy(CMSG_DATA(cm), &pi, sizeof pi);
    int early_done = 0;
    {
        struct io_uring_cqe cq[64];
        int n = reap(&r, cq, 64);
        early_done = n;
        for (int i = 0; i < n; i++) printf("lifetime: inline completion ud=%llu res=%d %s\n", (unsigned long long)cq[i].user_data, cq[i].res, cq[i].res < 0 ? strerror(-cq[i].res) : "");
    }
    printf("lifetime: submitted %d, %d completed inline; then scribbled msghdr+iovec+name and changed cmsg source .100 -> .1\n", sub, early_done);
    int done = early_done;
    for (int t = 0; t < 3000 && done < NSEND; t++) {
        usleep(10000);
        enter(&r, 0, 1);
        struct io_uring_cqe cq[64];
        int n = reap(&r, cq, 64);
        for (int i = 0; i < n; i++) printf("lifetime: later completion ud=%llu res=%d%s%s\n", (unsigned long long)cq[i].user_data, cq[i].res, cq[i].res < 0 ? " " : "", cq[i].res < 0 ? strerror(-cq[i].res) : "");
        done += n;
    }
    // what the client received
    struct timeval tv = {.tv_sec = 2};
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    int got = 0, from100 = 0, from1 = 0, intact = 0;
    for (;;) {
        char b[2048]; struct sockaddr_in src; socklen_t sl = sizeof src;
        ssize_t n = recvfrom(c, b, sizeof b, 0, (void *)&src, &sl);
        if (n < 0) break;
        char a[32]; inet_ntop(AF_INET, &src.sin_addr, a, sizeof a);
        int idx = atoi(b + 6);
        int ok = n == 1200 && idx >= 0 && idx < NSEND && memcmp(b, payloads[idx], 1200) == 0;
        printf("lifetime: client got %.8s from %s %s\n", b, a, ok ? "intact" : "CORRUPT");
        got++; intact += ok;
        if (!strcmp(a, "10.9.0.100")) from100++; else if (!strcmp(a, "10.9.0.1")) from1++;
    }
    printf("lifetime: client received %d of %d: %d from .100 (cmsg before), %d from .1 (cmsg after), %d intact\n", got, NSEND, from100, from1, intact);
    close(c); close(s); close(r.fd);
}

int main(int argc, char **argv) {
    unsigned modern = IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN;
    const char *what = argc > 1 ? argv[1] : "all";
    if (!strcmp(what, "all") || !strcmp(what, "layout")) {
        probe_layout(AF_INET, 1, 0, "10.9.0.100", 32, modern);
        probe_layout(AF_INET, 1, 0, "10.9.0.100", 16, modern);
        probe_layout(AF_INET, 1, 0, "10.9.0.100", 0, modern);
        probe_layout(AF_INET6, 0, 1, "10.9.0.100", 40, modern);
        probe_layout(AF_INET6, 0, 1, "10.9.0.100", 36, modern);
        probe_layout(AF_INET6, 0, 1, "fd00:9::100", 40, modern);
        probe_layout(AF_INET6, 1, 1, "10.9.0.100", 72, modern);
        probe_layout(AF_INET6, 1, 1, "10.9.0.100", 40, modern);
        probe_layout(AF_INET6, 1, 1, "fd00:9::100", 72, modern);
    }
    if (!strcmp(what, "all") || !strcmp(what, "lifetime")) {
        probe_lifetime(modern, 0);
        probe_lifetime(modern, 1);
        probe_lifetime(modern, 2);
    }
    return 0;
}
