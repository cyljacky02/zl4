// Closed-loop UDP request/reply rate through a relay: a sanity check for a
// gross change on the reply path, not a benchmark (loopback, one VM, no
// pinning). One process is the backend (echoes each request with a reply of
// <reply-bytes>), the other the client (keeps <window> requests outstanding
// on each of <flows> sockets for <seconds>).
//   udp_rate backend <port> <reply-bytes>
//   udp_rate client <host> <port> <flows> <window> <seconds>
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }

int main(int argc, char **argv) {
  if (argc >= 4 && !strcmp(argv[1], "backend")) {
    int s = socket(AF_INET, SOCK_DGRAM, 0), n = atoi(argv[3]);
    int big = 8 << 20; setsockopt(s, SOL_SOCKET, SO_RCVBUF, &big, sizeof big); setsockopt(s, SOL_SOCKET, SO_SNDBUF, &big, sizeof big);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(atoi(argv[2])), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    if (bind(s, (void *)&a, sizeof a)) { perror("bind"); return 1; }
    static char in[70000], out[70000];
    memset(out, 'r', sizeof out);
    for (;;) {
      struct sockaddr_in from; socklen_t fl = sizeof from;
      ssize_t r = recvfrom(s, in, sizeof in, 0, (void *)&from, &fl);
      if (r < 0) continue;
      memcpy(out, in, r < 8 ? r : 8);
      sendto(s, out, n, 0, (void *)&from, fl);
    }
  }
  if (argc >= 7 && !strcmp(argv[1], "client")) {
    int flows = atoi(argv[4]), window = atoi(argv[5]); double secs = atof(argv[6]);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(atoi(argv[3]))};
    inet_pton(AF_INET, argv[2], &a.sin_addr);
    struct pollfd *p = calloc(flows, sizeof *p);
    static char req[64], in[70000];
    memset(req, 'q', sizeof req);
    for (int i = 0; i < flows; i++) {
      p[i].fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0); p[i].events = POLLIN;
      connect(p[i].fd, (void *)&a, sizeof a);
      for (int w = 0; w < window; w++) send(p[i].fd, req, sizeof req, 0);
    }
    unsigned long long replies = 0, bytes = 0, resent = 0;
    double t0 = now(), end = t0 + secs, last = t0;
    while (now() < end) {
      int r = poll(p, flows, 200);
      if (r == 0) { // a window lost to a drop: refill so the loop cannot stall
        if (now() - last > 0.2) { for (int i = 0; i < flows; i++) for (int w = 0; w < window; w++) { send(p[i].fd, req, sizeof req, 0); resent++; } last = now(); }
        continue;
      }
      for (int i = 0; i < flows; i++) {
        if (!(p[i].revents & POLLIN)) continue;
        for (;;) {
          ssize_t n = recv(p[i].fd, in, sizeof in, 0);
          if (n < 0) break;
          replies++; bytes += n; last = now();
          send(p[i].fd, req, sizeof req, 0);
        }
      }
    }
    double dt = now() - t0;
    printf("%.0f replies/s  %.1f MB/s  (%llu replies, %llu refill sends)\n", replies / dt, bytes / dt / 1e6, replies, resent);
    return 0;
  }
  fprintf(stderr, "usage: see source\n");
  return 2;
}
