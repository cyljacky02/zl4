// What does io_uring read again after the submission, when a SENDMSG on a
// UDP socket has to wait for room in the send buffer?
//
//   cc -O2 sendmsg_lifetime.c -o sendmsg_lifetime -luring
//   sendmsg_lifetime <dst-ip> <port> <named-source> <other-source> <which>
//
// The socket's send buffer is filled first, so the SENDMSG cannot be sent at
// submission and io_uring parks it until the buffer drains. While it is
// parked, <which> names the one piece of user memory this program overwrites:
//
//   none     nothing: the control
//   control  the control message: its source becomes <other-source>
//   name     the destination address: its port becomes <port>+1
//   iov      the iovec: it points at another payload
//   hdr      the msghdr: no control, and a name with <port>+1
//   payload  the payload bytes themselves
//
// The receiver (sendmsg_lifetime.py) reports what arrived. Run through that
// script: it builds the network and slows the link so the buffer stays full.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <liburing.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 6) return 2;
    const char *which = argv[5];
    int port = atoi(argv[2]);
    struct sockaddr_in dst = {.sin_family = AF_INET, .sin_port = htons(port)}, dst2;
    inet_pton(AF_INET, argv[1], &dst.sin_addr);
    dst2 = dst;
    dst2.sin_port = htons(port + 1);
    struct in_addr named, other;
    inet_pton(AF_INET, argv[3], &named);
    inet_pton(AF_INET, argv[4], &other);

    int s = socket(AF_INET, SOCK_DGRAM, 0);
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_SNDBUF, &one, sizeof one); // the kernel's minimum
    struct sockaddr_in any = {.sin_family = AF_INET};
    if (bind(s, (struct sockaddr *)&any, sizeof any)) return 3;

    // Fill the send buffer: the link holds these, and they stay charged to the socket.
    char fill[1200];
    memset(fill, 'F', sizeof fill);
    int filled = 0;
    while (filled < 256 && sendto(s, fill, sizeof fill, MSG_DONTWAIT, (struct sockaddr *)&dst, sizeof dst) > 0) filled++;
    int fill_errno = errno;

    char payload[64], alt[64];
    memset(payload, 'R', sizeof payload); // the real one
    memset(alt, 'A', sizeof alt);
    struct iovec iov = {.iov_base = payload, .iov_len = sizeof payload};
    union { char buf[CMSG_SPACE(sizeof(struct in_pktinfo))]; struct cmsghdr align; } ctl;
    memset(&ctl, 0, sizeof ctl);
    struct cmsghdr *c = (struct cmsghdr *)ctl.buf;
    c->cmsg_level = IPPROTO_IP;
    c->cmsg_type = IP_PKTINFO;
    c->cmsg_len = CMSG_LEN(sizeof(struct in_pktinfo));
    struct in_pktinfo *pi = (struct in_pktinfo *)CMSG_DATA(c);
    pi->ipi_spec_dst = named;
    struct msghdr msg = {.msg_name = &dst, .msg_namelen = sizeof dst, .msg_iov = &iov, .msg_iovlen = 1,
                         .msg_control = ctl.buf, .msg_controllen = CMSG_LEN(sizeof(struct in_pktinfo))};

    struct io_uring ring;
    if (io_uring_queue_init(8, &ring, IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN)) return 4;
    struct io_uring_sqe *sqe = io_uring_get_sqe(&ring);
    io_uring_prep_sendmsg(sqe, s, &msg, MSG_NOSIGNAL);
    int submitted = io_uring_submit(&ring);

    struct io_uring_cqe *cqe;
    int parked = io_uring_peek_cqe(&ring, &cqe) == -EAGAIN;

    if (!strcmp(which, "control")) pi->ipi_spec_dst = other;
    else if (!strcmp(which, "name")) dst.sin_port = htons(port + 1);
    else if (!strcmp(which, "iov")) iov.iov_base = alt;
    else if (!strcmp(which, "hdr")) { msg.msg_control = NULL; msg.msg_controllen = 0; msg.msg_name = &dst2; }
    else if (!strcmp(which, "payload")) memset(payload, 'X', sizeof payload);

    int res = -1;
    if (io_uring_wait_cqe(&ring, &cqe) == 0) res = cqe->res;
    printf("filled=%d(errno %d) submitted=%d parked=%s res=%d\n", filled, fill_errno, submitted, parked ? "yes" : "NO", res);
    return 0;
}
