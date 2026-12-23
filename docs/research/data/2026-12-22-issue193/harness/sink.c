// lab-sink: the backend of the #167 laboratory. One thread, epoll.
//
// Answers every intact request with the reply length it asks for, and keeps
// the up-direction account per service port: what arrived, what arrived twice,
// what arrived damaged, how long it took, and from which proxy source port
// each flow came (a change of source port is a moved session).
//
//   lab-sink --out FILE --run N [--udp IP:PORT]... [--tcp IP:PORT]...
//            [--cpu N] [--fifo P] [--rcvbuf B] [--ontime-us D] [--quiet-reply 1/N]
//            [--plant loss-up:P | loss-down:P | dup:P | corrupt:P | late:P:MS | foreign:P]
//
// The --plant options are the harness's negative controls. They damage this
// program's own replies (or forget its own receipts); they never touch a proxy.
#include "lab.h"

#define BATCH 64
#define MAXFLOW 65536
#define MAXPORT 16
#define DG 2048
#define IVNS 100000000ull
#define SVC_SLOW 7 // slow clients that share a listener with others are a service of their own: counted apart from flow 1000 and sequence 2^22 on

struct port {
  int fd;
  bool tcp;
  u16 port;
  u64 rx, uniq, dup, corrupt, stale, replies, reply_err, bytes, late, accepted, aborted, eof_mid;
  u64 first_ns, last_ns;
  u8 *seen; // bitmap by seq
  u64 seen_bits;
  u32 *src; // per flow: last proxy source port
  u64 moves;
  struct { u64 t; u32 flow; u16 from, to; } mv[4096];
  u32 *upl; // up latency, 100 ns units, unique arrivals
  u64 nup, capup;
};
static struct port ports[MAXPORT];
static int nports;
static u32 run_id;
static u64 ontime_ns = 50000000ull;
static u32 reply_every = 1;
static double p_loss_up, p_loss_down, p_dup, p_corrupt, p_late, p_foreign;
static u64 late_ns;
static volatile sig_atomic_t stop;
static void on_term(int s) { (void)s; stop = 1; }

static u64 rng = 0x1670167;
static bool chance(double p) {
  if (p <= 0) return false;
  rng = mix(rng);
  return (double)(rng >> 11) / 9007199254740992.0 < p;
}

static bool mark(struct port *p, u64 seq) { // true if new
  if (seq >= p->seen_bits) {
    u64 nb = p->seen_bits ? p->seen_bits : 1 << 20;
    while (nb <= seq) nb *= 2;
    if (nb > 1ull << 32) return true;
    p->seen = realloc(p->seen, nb / 8);
    if (!p->seen) abort();
    memset(p->seen + p->seen_bits / 8, 0, (nb - p->seen_bits) / 8);
    p->seen_bits = nb;
  }
  u8 b = (u8)(1u << (seq & 7));
  if (p->seen[seq >> 3] & b) return false;
  p->seen[seq >> 3] |= b;
  return true;
}
static void up_lat(struct port *p, u64 ns) {
  if (p->nup == p->capup) {
    p->capup = p->capup ? p->capup * 2 : 65536;
    p->upl = realloc(p->upl, p->capup * 4);
    if (!p->upl) abort();
  }
  p->upl[p->nup++] = ns / 100 > UINT32_MAX ? UINT32_MAX : (u32)(ns / 100);
}
static void account(struct port *p, const struct hdr *h, u16 sport, u64 t) {
  if (!p->first_ns) p->first_ns = t;
  p->last_ns = t;
  bool slow = h->svc == SVC_SLOW;
  u32 flow = h->flow + (slow ? 1000 : 0);
  if (!mark(p, h->seq + (slow ? 1u << 22 : 0))) {
    p->dup++;
    return;
  }
  p->uniq++;
  p->bytes += h->len;
  u64 l = t > h->t_int ? t - h->t_int : 0;
  if (l > ontime_ns) p->late++;
  up_lat(p, l);
  if (!p->tcp && flow < MAXFLOW) {
    if (p->src[flow] && p->src[flow] != sport) {
      if (p->moves < 4096) {
        p->mv[p->moves].t = t;
        p->mv[p->moves].flow = flow;
        p->mv[p->moves].from = (u16)p->src[flow];
        p->mv[p->moves].to = sport;
      }
      p->moves++;
    }
    p->src[flow] = sport;
  }
}

// Late plant: a FIFO is enough because the delay is constant.
struct delayed { u64 due; int fd; struct sockaddr_in to; u32 len; u8 *b; };
static struct delayed *dq;
static u32 dq_h, dq_t;
#define DQ 65536

static void udp_ready(struct port *p) {
  static u8 rb[BATCH][DG], tb[BATCH * 2][DG];
  static struct mmsghdr rm[BATCH], tm[BATCH * 2];
  static struct iovec ri[BATCH], ti[BATCH * 2];
  static struct sockaddr_in ra[BATCH], ta[BATCH * 2];
  for (int round = 0; round < 8; round++) {
    for (int i = 0; i < BATCH; i++) {
      ri[i] = (struct iovec){rb[i], DG};
      rm[i].msg_hdr = (struct msghdr){.msg_name = &ra[i], .msg_namelen = sizeof ra[i], .msg_iov = &ri[i], .msg_iovlen = 1};
    }
    int n = recvmmsg(p->fd, rm, BATCH, MSG_DONTWAIT, NULL);
    if (n <= 0) return;
    u64 t = now_ns();
    int k = 0;
    for (int i = 0; i < n; i++) {
      const struct hdr *h = (void *)rb[i];
      u32 len = rm[i].msg_len;
      p->rx++;
      if (len < HLEN || !hdr_ok(h) || h->len != len || h->dir != UP ||
          !body_ok(rb[i] + HLEN, pat_off(h->seq, UP), 0, len - HLEN)) {
        p->corrupt++;
        continue;
      }
      if (h->run != run_id) {
        p->stale++;
        continue;
      }
      if (chance(p_loss_up)) continue; // planted: as if it never arrived
      account(p, h, ntohs(ra[i].sin_port), t);
      if (reply_every > 1 && h->seq % reply_every) continue;
      if (chance(p_loss_down)) {
        p->replies++; // planted: answered, but the answer is lost
        continue;
      }
      u32 rl = h->rlen < HLEN ? HLEN : h->rlen > DG ? DG : h->rlen;
      hdr_make((struct hdr *)tb[k], h->svc, DOWN, h->flags, h->run, h->flow ^ chance(p_foreign), h->seq, h->t_int, t, rl, h->len); // planted: named as another flow's
      memcpy(tb[k] + HLEN, pat_at(pat_off(h->seq, DOWN), 0), rl - HLEN);
      if (chance(p_corrupt)) tb[k][HLEN + mix(h->seq) % (rl - HLEN + (rl == HLEN))] ^= 0x10;
      if (chance(p_late) && dq_t - dq_h < DQ) {
        struct delayed *d = &dq[dq_t++ % DQ];
        *d = (struct delayed){t + late_ns, p->fd, ra[i], rl, malloc(rl)};
        memcpy(d->b, tb[k], rl);
        p->replies++;
        continue;
      }
      ta[k] = ra[i];
      ti[k] = (struct iovec){tb[k], rl};
      tm[k].msg_hdr = (struct msghdr){.msg_name = &ta[k], .msg_namelen = sizeof ta[k], .msg_iov = &ti[k], .msg_iovlen = 1};
      k++;
      if (chance(p_dup)) {
        memcpy(tb[k], tb[k - 1], rl);
        ta[k] = ra[i];
        ti[k] = (struct iovec){tb[k], rl};
        tm[k].msg_hdr = (struct msghdr){.msg_name = &ta[k], .msg_namelen = sizeof ta[k], .msg_iov = &ti[k], .msg_iovlen = 1};
        k++;
      }
    }
    for (int s = 0; s < k;) {
      int m = sendmmsg(p->fd, tm + s, (unsigned)(k - s), 0);
      if (m <= 0) {
        // A pending ICMP error is reported here once and is not about this datagram.
        if (errno == ECONNREFUSED || errno == EINTR) continue;
        p->reply_err++;
        s++;
        continue;
      }
      p->replies += (u64)m;
      s += m;
    }
    if (n < BATCH) return;
  }
}

struct conn {
  struct port *p;
  int fd;
  struct hdr h;     // request being read
  u32 hgot;
  u64 bgot;
  u32 off;
  struct hdr r;     // reply being written
  u64 wgot;         // bytes of the reply written
  bool writing, bad, armed_out;
};
static int ep;
static void conn_close(struct conn *c, bool abort_) {
  if (abort_) {
    struct linger l = {1, 0};
    setsockopt(c->fd, SOL_SOCKET, SO_LINGER, &l, sizeof l);
  }
  close(c->fd);
  free(c);
}
static void arm(struct conn *c, bool out) {
  if (c->armed_out == out) return;
  struct epoll_event e = {.events = out ? EPOLLOUT : EPOLLIN, .data.ptr = c};
  epoll_ctl(ep, EPOLL_CTL_MOD, c->fd, &e);
  c->armed_out = out;
}
// Returns false when the connection is gone.
static bool conn_run(struct conn *c) {
  static u8 buf[256 * 1024];
  for (int spins = 0; spins < 16;) {
    if (c->writing) {
      u32 off = pat_off(c->r.seq, DOWN);
      while (c->wgot < c->r.len) {
        struct iovec v[2];
        int nv = 0;
        if (c->wgot < HLEN) v[nv++] = (struct iovec){(u8 *)&c->r + c->wgot, HLEN - c->wgot};
        u64 bp = c->wgot > HLEN ? c->wgot - HLEN : 0, bl = c->r.len - HLEN - bp;
        if (bl > 512 * 1024) bl = 512 * 1024;
        if (bl) v[nv++] = (struct iovec){(void *)pat_at(off, bp), bl};
        struct msghdr m = {.msg_iov = v, .msg_iovlen = (size_t)nv};
        ssize_t w = sendmsg(c->fd, &m, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (w < 0) {
          if (errno == EAGAIN) {
            arm(c, true);
            return true;
          }
          c->p->aborted++;
          conn_close(c, false);
          return false;
        }
        c->wgot += (u64)w;
      }
      c->p->replies++;
      c->writing = false;
      arm(c, false);
      if (c->r.flags & F_CLOSE) {
        conn_close(c, false);
        return false;
      }
      spins++;
    }
    ssize_t n;
    if (c->hgot < HLEN) {
      n = recv(c->fd, (u8 *)&c->h + c->hgot, HLEN - c->hgot, MSG_DONTWAIT);
    } else {
      u64 want = c->h.len - HLEN - c->bgot;
      n = want ? recv(c->fd, buf, want < sizeof buf ? want : sizeof buf, MSG_DONTWAIT) : 0;
      if (!want) goto whole;
    }
    if (n < 0) {
      if (errno == EAGAIN) return true;
      c->p->aborted++;
      conn_close(c, false);
      return false;
    }
    if (n == 0) {
      if (c->hgot) c->p->eof_mid++;
      conn_close(c, false);
      return false;
    }
    if (c->hgot < HLEN) {
      c->hgot += (u32)n;
      if (c->hgot < HLEN) continue;
      if (!hdr_ok(&c->h) || c->h.dir != UP) { // the stream is unusable from here
        c->p->corrupt++;
        conn_close(c, true);
        return false;
      }
      if (c->h.run != run_id) c->p->stale++;
      c->off = pat_off(c->h.seq, UP);
      c->bgot = 0;
      c->bad = false;
      if (c->h.len > HLEN) continue;
    } else {
      if (!body_ok(buf, c->off, c->bgot, (u64)n)) c->bad = true;
      c->bgot += (u64)n;
      if (c->bgot < c->h.len - HLEN) continue;
    }
  whole:;
    u64 t = now_ns();
    c->p->rx++;
    if (c->bad) c->p->corrupt++;
    else if (c->h.run == run_id) account(c->p, &c->h, 0, t);
    c->hgot = 0;
    if (c->bad || c->h.run != run_id) continue;
    if (chance(p_loss_up) || chance(p_loss_down)) continue;
    u32 rl = c->h.rlen < HLEN ? HLEN : c->h.rlen;
    hdr_make(&c->r, c->h.svc, DOWN, c->h.flags, c->h.run, c->h.flow, c->h.seq, c->h.t_int, t, rl, c->h.len);
    if (chance(p_corrupt)) c->r.sum ^= 1;
    c->wgot = 0;
    c->writing = true;
  }
  return true; // level-triggered: other connections get their turn
}

static int cmp32(const void *a, const void *b) {
  u32 x = *(const u32 *)a, y = *(const u32 *)b;
  return x < y ? -1 : x > y;
}

int main(int argc, char **argv) {
  const char *out = NULL;
  int cpu = -1, prio = 0, rcvbuf = 16 << 20;
  prctl(PR_SET_TIMERSLACK, 1);
  nofile();
  pat_init();
  ep = epoll_create1(0);
  dq = calloc(DQ, sizeof *dq);
  for (int i = 1; i < argc; i++) {
    const char *a = argv[i], *v = i + 1 < argc ? argv[i + 1] : NULL;
    if (!v) die("%s needs a value", a);
    i++;
    if (!strcmp(a, "--out")) out = v;
    else if (!strcmp(a, "--run")) run_id = (u32)strtoul(v, 0, 0);
    else if (!strcmp(a, "--cpu")) cpu = atoi(v);
    else if (!strcmp(a, "--fifo")) prio = atoi(v);
    else if (!strcmp(a, "--rcvbuf")) rcvbuf = atoi(v);
    else if (!strcmp(a, "--ontime-us")) ontime_ns = strtoull(v, 0, 0) * 1000;
    else if (!strcmp(a, "--reply-every")) reply_every = (u32)atoi(v);
    else if (!strcmp(a, "--plant")) {
      double p = strchr(v, ':') ? atof(strchr(v, ':') + 1) : 0;
      if (!strncmp(v, "loss-up:", 8)) p_loss_up = p;
      else if (!strncmp(v, "loss-down:", 10)) p_loss_down = p;
      else if (!strncmp(v, "dup:", 4)) p_dup = p;
      else if (!strncmp(v, "corrupt:", 8)) p_corrupt = p;
      else if (!strncmp(v, "foreign:", 8)) p_foreign = p;
      else if (!strncmp(v, "late:", 5)) {
        p_late = p;
        late_ns = (u64)(atof(strrchr(v, ':') + 1) * 1e6);
      } else die("unknown plant %s", v);
    } else if (!strcmp(a, "--udp") || !strcmp(a, "--tcp")) {
      if (nports == MAXPORT) die("too many ports");
      struct port *p = &ports[nports++];
      struct sockaddr_in s = addr(v);
      int one = 1;
      p->tcp = a[2] == 't';
      p->port = ntohs(s.sin_port);
      p->fd = socket(AF_INET, (p->tcp ? SOCK_STREAM : SOCK_DGRAM) | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
      setsockopt(p->fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
      if (!p->tcp) sockbuf(p->fd, rcvbuf);
      if (bind(p->fd, (void *)&s, sizeof s)) die("bind %s", v);
      if (p->tcp && listen(p->fd, 65535)) die("listen %s", v);
      p->src = calloc(MAXFLOW, 4);
      struct epoll_event e = {.events = EPOLLIN, .data.ptr = p};
      epoll_ctl(ep, EPOLL_CTL_ADD, p->fd, &e);
    } else die("unknown option %s", a);
  }
  if (!out) die("--out is required");
  pin(cpu);
  fifo(prio);
  signal(SIGTERM, on_term);
  signal(SIGINT, on_term);
  signal(SIGPIPE, SIG_IGN);
  printf("ready\n");
  fflush(stdout);
  u64 t0 = now_ns(), c0 = cpu_ns();
  struct epoll_event ev[256];
  while (!stop) {
    int n = epoll_wait(ep, ev, 256, dq_h != dq_t ? 1 : 200);
    u64 t = now_ns();
    while (dq_h != dq_t && dq[dq_h % DQ].due <= t) {
      struct delayed *d = &dq[dq_h++ % DQ];
      sendto(d->fd, d->b, d->len, 0, (void *)&d->to, sizeof d->to);
      free(d->b);
    }
    for (int i = 0; i < n; i++) {
      struct port *p = ev[i].data.ptr;
      if (p >= ports && p < ports + MAXPORT) {
        if (!p->tcp) {
          udp_ready(p);
          continue;
        }
        for (int k = 0; k < 64; k++) {
          int fd = accept4(p->fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
          if (fd < 0) break;
          int one = 1;
          setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
          p->accepted++;
          struct conn *c = calloc(1, sizeof *c);
          c->p = p;
          c->fd = fd;
          struct epoll_event e = {.events = EPOLLIN, .data.ptr = c};
          epoll_ctl(ep, EPOLL_CTL_ADD, fd, &e);
        }
      } else {
        conn_run(ev[i].data.ptr);
      }
    }
  }
  u64 wall = now_ns() - t0, cpuu = cpu_ns() - c0;
  FILE *f = fopen(out, "w");
  if (!f) die("open %s", out);
  fprintf(f, "{\"run\":%u,\"wall_ns\":%lu,\"cpu_ns\":%lu,\"ontime_us\":%lu,\"ports\":{", run_id, wall, cpuu, ontime_ns / 1000);
  for (int i = 0; i < nports; i++) {
    struct port *p = &ports[i];
    qsort(p->upl, p->nup, 4, cmp32);
#define Q(q) (p->nup ? p->upl[(u64)((double)(p->nup - 1) * (q))] / 10.0 : 0.0)
    fprintf(f,
            "%s\"%s%u\":{\"rx\":%lu,\"unique\":%lu,\"dup\":%lu,\"corrupt\":%lu,\"stale\":%lu,\"late\":%lu,\"bytes\":%lu,"
            "\"replies\":%lu,\"reply_err\":%lu,\"accepted\":%lu,\"aborted\":%lu,\"eof_mid\":%lu,\"sock_drops\":%u,"
            "\"first_ns\":%lu,\"last_ns\":%lu,\"up_us\":{\"p50\":%.1f,\"p90\":%.1f,\"p99\":%.1f,\"p999\":%.1f,\"max\":%.1f},"
            "\"moves\":%lu,\"move_log\":[",
            i ? "," : "", p->tcp ? "tcp" : "udp", p->port, p->rx, p->uniq, p->dup, p->corrupt, p->stale, p->late, p->bytes,
            p->replies, p->reply_err, p->accepted, p->aborted, p->eof_mid, sock_drops(p->fd), p->first_ns, p->last_ns, Q(.5),
            Q(.9), Q(.99), Q(.999), Q(1), p->moves);
    for (u64 k = 0; k < p->moves && k < 4096; k++)
      fprintf(f, "%s[%lu,%u,%u,%u]", k ? "," : "", p->mv[k].t, p->mv[k].flow, p->mv[k].from, p->mv[k].to);
    fprintf(f, "]}");
  }
  fprintf(f, "}}\n");
  fclose(f);
  return 0;
}
