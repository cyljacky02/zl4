// What does io_uring report for a UDP datagram that does not fit its provided
// buffer, and for an empty one? Two candidate designs for zl4's reply path:
//   A: multishot RECV with MSG_TRUNC in the receive flags
//   B: multishot RECVMSG (io_uring_recvmsg_out header, msg_namelen = 0)
// plus the current behaviour (plain multishot RECV) as control.
// Ring flags match zl4's workers: SINGLE_ISSUER | DEFER_TASKRUN.
//   cc -O2 trunc_semantics.c -luring -o trunc_semantics && ./trunc_semantics
#define _GNU_SOURCE
#include <liburing.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/utsname.h>
#include <unistd.h>

#define BSIZE 64
#define NBUF 16
#define BGID 7

static struct io_uring ring;
static struct io_uring_buf_ring *br;
static unsigned char *arena;

static void pair(int *rx, int *tx) {
  struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  socklen_t l = sizeof a;
  *rx = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
  *tx = socket(AF_INET, SOCK_DGRAM, 0);
  bind(*rx, (void *)&a, sizeof a);
  getsockname(*rx, (void *)&a, &l);
  struct sockaddr_in b = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  bind(*tx, (void *)&b, sizeof b);
  connect(*tx, (void *)&a, sizeof a);
  l = sizeof b;
  getsockname(*tx, (void *)&b, &l);
  connect(*rx, (void *)&b, sizeof b);
}

static void arm(int fd, int mode, struct msghdr *mh) {
  struct io_uring_sqe *s = io_uring_get_sqe(&ring);
  if (mode == 2) {
    io_uring_prep_recvmsg_multishot(s, fd, mh, 0);
  } else {
    io_uring_prep_recv_multishot(s, fd, NULL, 0, mode == 1 ? MSG_TRUNC : 0);
  }
  s->flags |= IOSQE_BUFFER_SELECT;
  s->buf_group = BGID;
  s->user_data = 1;
  io_uring_submit(&ring);
}

int main(void) {
  struct utsname u;
  uname(&u);
  struct io_uring_params p = {.flags = IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN};
  if (io_uring_queue_init_params(64, &ring, &p)) { perror("ring"); return 1; }
  int err;
  br = io_uring_setup_buf_ring(&ring, NBUF, BGID, 0, &err);
  if (!br) { fprintf(stderr, "buf ring: %d\n", err); return 1; }
  arena = malloc(BSIZE * NBUF);
  for (int i = 0; i < NBUF; i++) io_uring_buf_ring_add(br, arena + i * BSIZE, BSIZE, i, io_uring_buf_ring_mask(NBUF), i);
  io_uring_buf_ring_advance(br, NBUF);

  static const int sizes[] = {10, 63, 64, 65, 200, 0, 5};
  static const char *names[] = {"control: RECV, flags 0 (today)", "A: RECV + MSG_TRUNC", "B: RECVMSG multishot, namelen 0"};
  printf("# kernel %s, provided buffers of %d bytes\n", u.release, BSIZE);
  for (int mode = 0; mode < 3; mode++) {
    int rx, tx;
    pair(&rx, &tx);
    struct msghdr mh = {0};
    arm(rx, mode, &mh);
    printf("%s\n", names[mode]);
    for (unsigned k = 0; k < sizeof sizes / sizeof *sizes; k++) {
      unsigned char out[256];
      memset(out, 'a' + k, sizeof out);
      send(tx, out, sizes[k], 0);
      struct io_uring_cqe *c;
      struct __kernel_timespec ts = {.tv_nsec = 200000000};
      int r = io_uring_wait_cqe_timeout(&ring, &c, &ts);
      if (r) { printf("  sent %3d: no completion (%d)\n", sizes[k], r); continue; }
      int more = !!(c->flags & IORING_CQE_F_MORE), hasbuf = !!(c->flags & IORING_CQE_F_BUFFER);
      int bid = hasbuf ? (int)(c->flags >> IORING_CQE_BUFFER_SHIFT) : -1;
      printf("  sent %3d: res=%4d buffer=%2d more=%d", sizes[k], c->res, bid, more);
      if (mode == 2 && hasbuf && c->res >= (int)sizeof(struct io_uring_recvmsg_out)) {
        struct io_uring_recvmsg_out *o = (void *)(arena + bid * BSIZE);
        printf("  hdr: payloadlen=%u flags=%#x%s", o->payloadlen, o->flags, (o->flags & MSG_TRUNC) ? " (MSG_TRUNC)" : "");
      }
      if (mode == 1 && c->res > BSIZE) printf("  -> truncation visible: res > %d", BSIZE);
      if (mode == 0 && sizes[k] > BSIZE) printf("  -> indistinguishable from a %d-byte datagram", BSIZE);
      printf("\n");
      int res = c->res;
      io_uring_cqe_seen(&ring, c);
      if (hasbuf) { io_uring_buf_ring_add(br, arena + bid * BSIZE, BSIZE, bid, io_uring_buf_ring_mask(NBUF), 0); io_uring_buf_ring_advance(br, 1); }
      if (!more) arm(rx, mode, &mh);
      (void)res;
    }
    close(rx);
    close(tx);
    struct io_uring_cqe *c;
    struct __kernel_timespec ts = {.tv_nsec = 50000000};
    while (!io_uring_wait_cqe_timeout(&ring, &c, &ts)) io_uring_cqe_seen(&ring, c);
  }
  return 0;
}
