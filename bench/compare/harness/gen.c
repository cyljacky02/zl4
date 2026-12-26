// lab-gen: the open-loop load generator of the #167 laboratory.
//
//   lab-gen udp|tcp|churn --to IP:PORT --bind IP[,IP...] --out FILE --run N --svc N
//           --phases RATE@SECS[,RATE@SECS...] [--flows N] [--sizes A[,B]] [--rsizes A[,B]]
//           [--ontime-us D] [--drain-ms M] [--iv-ms M] [--start-at NS] [--events FILE]
//           [--cpu-tx N] [--cpu-rx N] [--fifo P]
//           [--sports PORT,...] (udp: the source port of each flow, instead of a fixed range)
//           [--read-rate BYTES/S] [--rcvbuf B] [--conn-timeout-ms M] [--reply-timeout-ms M]
//   lab-gen selftest
//
// Message i has an intended send time fixed before the run starts. Latency is
// always counted from that time, never from the actual send, so a stall of the
// proxy (or of this program) is charged to every message it delays. A message
// that could not be sent, or was never answered, is `missing`: it is counted,
// and percentiles are given both over delivered messages and with missing ones
// at infinity.
//
// udp    one connected socket per flow; one thread sends, one receives
// tcp    `flows` persistent connections, messages in order on each; a broken
//        connection is recorded and reopened, what was in flight is not replayed
// churn  one connection per message; the receiver closes after its reply
#include "lab.h"

#define MAXPH 16
#define MAXCL 4
enum { S_UNSENT, S_SENT, S_OK, S_REFUSED, S_RESET, S_EOF, S_TIMEOUT, S_SENDERR, S_CORRUPT, S_N };
static const char *sname[S_N] = {"unsent", "unanswered", "ok", "refused", "reset", "eof", "timeout", "send_error", "corrupt"};

static struct { double rate, secs; u64 start, first, n; } ph[MAXPH];
static int nph, ncl = 1, iv_ms = 100, cpu_tx = -1, cpu_rx = -1, prio, client_rcvbuf;
static u32 flows = 16, run_id, sizes[MAXCL] = {64}, rsizes[MAXCL];
static u16 svc;
static u64 total, base, end_sched, ontime_ns = 50000000ull, drain_ns = 1000000000ull;
static u64 conn_to = 1000000000ull, reply_to, read_rate;
static struct sockaddr_in to, from[64];
static int nfrom;
static u16 *sports; // udp: per flow, or NULL
static u32 nsports;
static u32 *lag, *upl, *rtt; // 100 ns units; rtt 0 = none
static _Atomic u8 *st;
static u64 *done_iv, n_iv;
static u64 c_reorder, *lastseq; // replies that arrive after a later one of their flow
static u64 c_dup, c_corrupt, c_foreign, c_stale, c_econnref, c_senderr, c_rxdrops, tx_cpu, rx_cpu;
static atomic_bool tx_done;

static u64 sched(u64 s) {
  int p = 0;
  while (p + 1 < nph && s >= ph[p + 1].first) p++;
  // Placed at a fixed pseudo-random point of its slot, so that the schedule
  // cannot beat against a proxy's timer tick.
  double f = (double)(mix(s ^ 0x5eed) >> 11) / 9007199254740992.0;
  return base + ph[p].start + (u64)(((double)(s - ph[p].first) + f) / ph[p].rate * 1e9);
}
static u32 u100(u64 ns) { return ns / 100 >= UINT32_MAX ? UINT32_MAX : (u32)(ns / 100) + 1; }

static void done(u64 seq, u64 t_int, u64 t_sink, u64 t, u32 bytes) {
  upl[seq] = u100(t_sink > t_int ? t_sink - t_int : 0);
  rtt[seq] = u100(t > t_int ? t - t_int : 0);
  st[seq] = S_OK;
  u64 k = (t - base) / ((u64)iv_ms * 1000000);
  if (t >= base && k < n_iv) done_iv[k] += bytes;
}

enum { V_OK, V_CORRUPT, V_STALE, V_FOREIGN };
static int verdict(const struct hdr *h, u32 flow) { // header only; the body is checked by the caller
  if (!hdr_ok(h)) return V_CORRUPT;
  if (h->run != run_id) return V_STALE;
  if (h->svc != svc || h->flow != flow || h->seq >= total) return V_FOREIGN;
  if (h->dir != DOWN) return V_CORRUPT;
  return V_OK;
}

// ---- udp ----------------------------------------------------------------
static int *us;
static void sleep_until(u64 t) {
  struct timespec ts = {(time_t)(t / 1000000000ull), (long)(t % 1000000000ull)};
  clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL);
}
static void *udp_tx(void *x) {
  (void)x;
  pin(cpu_tx);
  fifo(prio);
  static u8 b[65536];
  u64 c0 = cpu_ns();
  for (u64 s = 0; s < total; s++) {
    u64 due = sched(s), t = now_ns();
    while (t < due) {
      if (due - t > 60000 || prio) sleep_until(due);
      t = now_ns();
    }
    u32 f = (u32)(s % flows), len = sizes[s % (u64)ncl], rl = rsizes[s % (u64)ncl];
    hdr_make((void *)b, svc, UP, 0, run_id, f, s, due, 0, len, rl);
    memcpy(b + HLEN, pat_at(pat_off(s, UP), 0), len - HLEN);
    lag[s] = u100(t - due);
    st[s] = S_SENT;
    ssize_t w = send(us[f], b, len, 0);
    for (int k = 0; w < 0 && errno == ECONNREFUSED && k < 4; k++) { // an earlier datagram's ICMP error
      c_econnref++;
      w = send(us[f], b, len, 0);
    }
    if (w < 0) {
      c_senderr++;
      if (!rtt[s]) st[s] = S_SENDERR;
    }
  }
  tx_cpu = cpu_ns() - c0;
  tx_done = true;
  return NULL;
}
static void *udp_rx(void *x) {
  int ep = *(int *)x;
  enum { B = 64, L = 2048 };
  static u8 b[B][L];
  struct mmsghdr m[B];
  struct iovec io[B];
  struct epoll_event ev[256];
  pin(cpu_rx);
  fifo(prio);
  for (int i = 0; i < B; i++) {
    io[i] = (struct iovec){b[i], L};
    m[i].msg_hdr = (struct msghdr){.msg_iov = &io[i], .msg_iovlen = 1};
  }
  u64 c0 = cpu_ns(), stop_at = 0;
  for (;;) {
    int n = epoll_wait(ep, ev, 256, 50);
    if (tx_done && !stop_at) stop_at = now_ns() + drain_ns;
    if (stop_at && now_ns() > stop_at) break;
    for (int i = 0; i < n; i++) {
      u32 f = ev[i].data.u32;
      int k = recvmmsg(us[f], m, B, MSG_DONTWAIT, NULL);
      if (k < 0 && errno == ECONNREFUSED) c_econnref++;
      u64 t = now_ns();
      for (int j = 0; j < k; j++) {
        const struct hdr *h = (void *)b[j];
        u32 len = m[j].msg_len;
        int v = len < HLEN || h->len != len ? V_CORRUPT : verdict(h, f);
        if (v == V_OK && !body_ok(b[j] + HLEN, pat_off(h->seq, DOWN), 0, len - HLEN)) v = V_CORRUPT;
        if (v == V_OK && h->seq % flows != f) v = V_FOREIGN;
        if (v == V_CORRUPT) c_corrupt++;
        else if (v == V_STALE) c_stale++;
        else if (v == V_FOREIGN) c_foreign++;
        else if (rtt[h->seq]) c_dup++;
        else {
          if (h->seq + 1 < lastseq[f]) c_reorder++;
          else lastseq[f] = h->seq + 1;
          done(h->seq, h->t_int, h->t_sink, t, h->rlen + len);
        }
      }
    }
  }
  rx_cpu = cpu_ns() - c0;
  for (u32 f = 0; f < flows; f++) c_rxdrops += sock_drops(us[f]);
  return NULL;
}
static void run_udp(void) {
  int ep = epoll_create1(0);
  us = calloc(flows, sizeof *us);
  lastseq = calloc(flows, sizeof *lastseq);
  for (u32 f = 0; f < flows; f++) {
    us[f] = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (us[f] < 0) die("socket for flow %u", f);
    sockbuf(us[f], flows > 1000 ? 1 << 18 : 1 << 22);
    struct sockaddr_in a = from[f % (u32)nfrom];
    a.sin_port = htons(sports ? sports[f] : (u16)(10000 + svc * 3000 + f / (u32)nfrom)); // services never share a source port
    if (bind(us[f], (void *)&a, sizeof a)) die("bind flow %u", f);
    if (connect(us[f], (void *)&to, sizeof to)) die("connect flow %u", f);
    struct epoll_event e = {.events = EPOLLIN, .data.u32 = f};
    epoll_ctl(ep, EPOLL_CTL_ADD, us[f], &e);
  }
  pthread_t r, t;
  pthread_create(&r, NULL, udp_rx, &ep);
  pthread_create(&t, NULL, udp_tx, NULL);
  pthread_join(t, NULL);
  pthread_join(r, NULL);
}

// ---- tcp and churn ---------------------------------------------------------
enum { C_FREE, C_CONNECTING, C_OPEN, C_WAIT };
struct conn {
  int fd, state, cerr;
  u32 id;
  u64 next_send, next_reply; // sequence numbers of this connection
  u64 sgot;                  // bytes sent of next_send
  struct hdr sh, rh;
  u32 rgot;
  u64 bgot;
  bool body_bad, blocked, replied;
  u64 t0, retry_at, quota_t;
  struct conn *nextfree;
};
static int ep;
static bool churn;
static struct conn *cs;
static u32 ncs;
static u64 due_seq, c_connects, c_conn_ok, c_conn_refused, c_conn_timeout, c_conn_other, c_broken_reset, c_broken_eof,
    c_broken_stuck, c_trunc, c_noeof, c_open;
#define EVMAX 65536
static struct { u64 t; u32 conn; const char *what; } *elog_;
static u32 nelog;
static void elog(u64 t, u32 c, const char *w) {
  if (nelog < EVMAX) {
    elog_[nelog].t = t;
    elog_[nelog].conn = c;
    elog_[nelog++].what = w;
  }
}
static void conn_open(struct conn *c, u64 t) {
  int one = 1;
  c->fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (c->fd < 0) die("socket");
  setsockopt(c->fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
  setsockopt(c->fd, IPPROTO_IP, IP_BIND_ADDRESS_NO_PORT, &one, sizeof one);
  if (client_rcvbuf) setsockopt(c->fd, SOL_SOCKET, SO_RCVBUF, &client_rcvbuf, sizeof client_rcvbuf);
  struct sockaddr_in a = from[c->id % (u32)nfrom];
  a.sin_port = 0;
  if (bind(c->fd, (void *)&a, sizeof a)) die("bind");
  c->state = C_CONNECTING;
  c->cerr = 0;
  c->t0 = t;
  c->sgot = c->rgot = 0;
  c->bgot = 0;
  c->blocked = c->replied = false;
  c->quota_t = t;
  c_connects++;
  struct epoll_event e = {.events = EPOLLOUT, .data.ptr = c};
  epoll_ctl(ep, EPOLL_CTL_ADD, c->fd, &e);
  if (connect(c->fd, (void *)&to, sizeof to) && errno != EINPROGRESS) {
    c->cerr = errno; // reported through the same path as an asynchronous failure
  }
}
static void want(struct conn *c, bool out) {
  struct epoll_event e = {.events = (out ? EPOLLOUT : 0) | (read_rate ? 0 : EPOLLIN), .data.ptr = c};
  epoll_ctl(ep, EPOLL_CTL_MOD, c->fd, &e);
}
static struct conn *freel;
static void conn_end(struct conn *c, u64 t, u8 why, const char *w) {
  // Everything handed to this connection and unanswered ends with it.
  if (churn) {
    if (!c->replied) st[c->next_send] = why;
  } else {
    if (c->sgot && c->next_send < total) c->next_send += flows; // partly sent
    for (u64 s = c->next_reply; s < c->next_send && s < total; s += flows) st[s] = why;
    if (c->rgot) c_trunc++;
    c->next_reply = c->next_send;
  }
  if (w) elog(t, c->id, w);
  close(c->fd);
  c->fd = -1;
  if (c->state == C_OPEN) c_open--;
  if (churn) {
    c->state = C_FREE;
    c->nextfree = freel;
    freel = c;
  } else {
    c->state = C_WAIT;
    c->retry_at = t + 10000000ull;
  }
}
static bool conn_send(struct conn *c) { // false when the connection ended
  while (c->next_send < due_seq && c->next_send < total && !(churn && c->sgot == UINT64_MAX)) {
    u64 s = c->next_send;
    u32 len = sizes[s % (u64)ncl], rl = rsizes[s % (u64)ncl];
    if (!c->sgot) {
      u64 d = sched(s);
      hdr_make(&c->sh, svc, UP, churn ? F_CLOSE : 0, run_id, churn ? 0 : c->id, s, d, 0, len, rl);
      lag[s] = u100(now_ns() - d);
    }
    u32 off = pat_off(s, UP);
    while (c->sgot < len) {
      struct iovec v[2];
      int nv = 0;
      if (c->sgot < HLEN) v[nv++] = (struct iovec){(u8 *)&c->sh + c->sgot, HLEN - c->sgot};
      u64 bp = c->sgot > HLEN ? c->sgot - HLEN : 0, bl = len - HLEN - bp;
      if (bl > 512 * 1024) bl = 512 * 1024;
      if (bl) v[nv++] = (struct iovec){(void *)pat_at(off, bp), bl};
      struct msghdr m = {.msg_iov = v, .msg_iovlen = (size_t)nv};
      ssize_t w = sendmsg(c->fd, &m, MSG_NOSIGNAL);
      if (w < 0) {
        if (errno == EAGAIN) {
          if (!c->blocked) want(c, c->blocked = true);
          return true;
        }
        c_broken_reset++;
        conn_end(c, now_ns(), S_RESET, "reset-on-send");
        return false;
      }
      c->sgot += (u64)w;
      st[s] = S_SENT;
    }
    if (churn) {
      c->sgot = UINT64_MAX;
      break;
    }
    c->sgot = 0;
    c->next_send += flows;
  }
  if (c->blocked) want(c, c->blocked = false);
  return true;
}
static void conn_recv(struct conn *c, u64 budget) {
  static u8 buf[256 * 1024];
  while (budget) {
    bool head = c->rgot < HLEN;
    u64 need = head ? HLEN - c->rgot : c->rh.len - HLEN - c->bgot;
    if (need > sizeof buf) need = sizeof buf;
    if (need > budget) need = budget;
    ssize_t n = recv(c->fd, head ? (u8 *)&c->rh + c->rgot : buf, need, MSG_DONTWAIT);
    u64 t = now_ns();
    if (n < 0) {
      if (errno == EAGAIN) return;
      if (churn && c->replied) c_noeof++; // answered, then reset instead of closed
      else c_broken_reset++;
      conn_end(c, t, S_RESET, churn && c->replied ? "reset-after-reply" : "reset");
      return;
    }
    if (n == 0) {
      if (churn && c->replied) {
        conn_end(c, t, S_OK, NULL);
        return;
      }
      if (churn && c->rgot) c_trunc++;
      c_broken_eof++;
      conn_end(c, t, S_EOF, c->rgot ? "eof-mid-reply" : "eof");
      return;
    }
    budget -= (u64)n;
    u64 expect = churn ? c->next_send : c->next_reply;
    if (head) {
      c->rgot += (u32)n;
      if (c->rgot < HLEN) continue;
      int v = verdict(&c->rh, churn ? 0 : c->id);
      if (v == V_OK && c->rh.seq != expect) v = c->rh.seq < expect ? V_STALE : V_FOREIGN;
      if (churn && c->replied) v = V_CORRUPT;
      if (v != V_OK) {
        if (v == V_CORRUPT) c_corrupt++;
        else if (v == V_STALE) c_dup++; // the same connection answered twice
        else c_foreign++;
        conn_end(c, t, S_CORRUPT, "bad-reply");
        return;
      }
      c->bgot = 0;
      c->body_bad = false;
      if (c->rh.len > HLEN) continue;
    } else {
      if (!body_ok(buf, pat_off(c->rh.seq, DOWN), c->bgot, (u64)n)) c->body_bad = true;
      c->bgot += (u64)n;
      if (c->bgot < c->rh.len - HLEN) continue;
    }
    c->rgot = 0;
    if (c->body_bad) {
      c_corrupt++;
      conn_end(c, t, S_CORRUPT, "bad-body");
      return;
    }
    done(c->rh.seq, c->rh.t_int, c->rh.t_sink, t, c->rh.rlen + c->rh.len);
    c->t0 = t;
    if (churn) c->replied = true;
    else c->next_reply += flows;
  }
}
static void run_tcp(void) {
  pin(cpu_tx);
  fifo(prio);
  ep = epoll_create1(0);
  elog_ = calloc(EVMAX, sizeof *elog_);
  ncs = churn ? 60000 : flows;
  cs = calloc(ncs, sizeof *cs);
  if (churn) {
    for (u32 i = ncs; i-- > 0;) {
      cs[i].id = i;
      cs[i].nextfree = freel;
      freel = &cs[i];
    }
  } else {
    for (u32 i = 0; i < flows; i++) { // connected before the schedule starts
      cs[i].id = i;
      cs[i].next_send = cs[i].next_reply = i;
      conn_open(&cs[i], now_ns());
    }
  }
  struct epoll_event ev[512];
  u64 c0 = cpu_ns(), scan = 0, stop_at = 0;
  u32 hi = 0;
  for (;;) {
    u64 t = now_ns(), next = due_seq < total ? sched(due_seq) : t + 5000000;
    if (due_seq >= total && !stop_at) stop_at = (t > end_sched ? t : end_sched) + drain_ns;
    if (stop_at && t >= stop_at) break;
    u64 w = next > t ? next - t : 0;
    if (w > 5000000) w = 5000000;
    struct timespec ts = {0, (long)w};
    int n = epoll_pwait2(ep, ev, 512, &ts, NULL);
    t = now_ns();
    for (int i = 0; i < n; i++) {
      struct conn *c = ev[i].data.ptr;
      if (c->fd < 0) continue;
      if (c->state == C_CONNECTING) {
        int e = 0;
        socklen_t l = sizeof e;
        getsockopt(c->fd, SOL_SOCKET, SO_ERROR, &e, &l);
        if (!e) e = c->cerr;
        if (e) {
          if (e == ECONNREFUSED) c_conn_refused++;
          else c_conn_other++;
          conn_end(c, t, e == ECONNREFUSED ? S_REFUSED : S_RESET, e == ECONNREFUSED ? "refused" : "connect-error");
          continue;
        }
        c->state = C_OPEN;
        c_open++;
        c_conn_ok++;
        if (!churn) elog(t, c->id, "connected");
        c->t0 = t;
        want(c, c->blocked = false);
        conn_send(c);
        continue;
      }
      if ((ev[i].events & EPOLLOUT) && !conn_send(c)) continue;
      if ((ev[i].events & (EPOLLIN | EPOLLHUP | EPOLLERR)) && !read_rate) conn_recv(c, 1 << 20);
    }
    t = now_ns();
    for (int k = 0; k < 256 && due_seq < total && sched(due_seq) <= t; k++) {
      u64 s = due_seq++;
      if (churn) {
        struct conn *c = freel;
        if (!c) continue; // stays unsent: 60000 connections are already open
        freel = c->nextfree;
        if (c->id > hi) hi = c->id;
        c->next_send = s;
        lag[s] = u100(now_ns() - sched(s));
        conn_open(c, now_ns());
      } else {
        struct conn *c = &cs[s % flows];
        if (c->state == C_OPEN && !c->blocked) conn_send(c);
      }
    }
    t = now_ns(); // connections opened just above started after the previous reading
    if (t - scan > 10000000ull) {
      scan = t;
      u32 lim = churn ? hi + 1 : ncs;
      for (u32 i = 0; i < lim; i++) {
        struct conn *c = &cs[i];
        if (c->state == C_WAIT && t >= c->retry_at && due_seq < total) conn_open(c, t);
        else if (c->state == C_CONNECTING && t > c->t0 && t - c->t0 > conn_to) {
          c_conn_timeout++;
          conn_end(c, t, S_TIMEOUT, "connect-timeout");
        } else if (c->state == C_OPEN) {
          if (read_rate) {
            u64 q = (u64)((double)(t - c->quota_t) / 1e9 * (double)read_rate);
            if (q >= 4096) {
              c->quota_t = t;
              conn_recv(c, q);
              if (c->fd < 0) continue;
            }
          }
          bool waiting = churn ? true : c->next_reply < c->next_send;
          u64 since = churn ? c->t0 : waiting && sched(c->next_reply) > c->t0 ? sched(c->next_reply) : c->t0;
          if (reply_to && waiting && t > since && t - since > reply_to) {
            if (churn && c->replied) c_noeof++;
            else c_broken_stuck++;
            conn_end(c, t, S_TIMEOUT, churn && c->replied ? "no-eof" : "no-reply");
          }
        }
      }
    }
  }
  tx_cpu = cpu_ns() - c0;
}

// ---- report ------------------------------------------------------------------
static int cmp32(const void *a, const void *b) {
  u32 x = *(const u32 *)a, y = *(const u32 *)b;
  return x < y ? -1 : x > y;
}
static void pct(FILE *f, const char *name, u32 *v, u64 n, u64 missing) {
  qsort(v, n, 4, cmp32);
#define P(q) (n ? (v[(u64)((double)(n - 1) * (q))] - 1) / 10.0 : 0.0)
  fprintf(f, "\"%s\":{\"n\":%lu,\"p50\":%.1f,\"p90\":%.1f,\"p99\":%.1f,\"p999\":%.1f,\"max\":%.1f", name, n, P(.5), P(.9), P(.99),
          P(.999), P(1));
  static const double q[3] = {.5, .99, .999};
  static const char *qn[3] = {"p50_all", "p99_all", "p999_all"};
  for (int i = 0; i < 3 && missing != UINT64_MAX; i++) { // with missing messages at infinity
    u64 k = (u64)((double)(n + missing ? n + missing - 1 : 0) * q[i]);
    if (k < n) fprintf(f, ",\"%s\":%.1f", qn[i], (v[k] - 1) / 10.0);
    else fprintf(f, ",\"%s\":null", qn[i]);
  }
  fprintf(f, "}");
}
static void report(const char *out, const char *mode) {
  FILE *f = fopen(out, "w");
  if (!f) die("open %s", out);
  u32 *v = malloc((total + 1) * 4);
  u64 wall = now_ns() - base, ot = ontime_ns / 100 + 1;
  fprintf(f, "{\"mode\":\"%s\",\"svc\":%u,\"run\":%u,\"base_ns\":%lu,\"wall_ns\":%lu,\"flows\":%u,\"ontime_us\":%lu,\"phases\":[", mode,
          svc, run_id, base, wall, flows, ontime_ns / 1000);
  for (int p = 0; p < nph; p++) fprintf(f, "%s[%.3f,%.3f]", p ? "," : "", ph[p].rate, ph[p].secs);
  fprintf(f, "],\"classes\":[");
  for (int c = 0; c < ncl; c++) {
    u64 cnt[S_N] = {0}, on = 0, late = 0, off = 0, n;
    for (u64 s = (u64)c; s < total; s += (u64)ncl) {
      off++;
      if (rtt[s] && st[s] == S_OK) (rtt[s] <= ot ? on++ : late++);
      else cnt[st[s]]++;
    }
    u64 miss = off - on - late;
    fprintf(f, "%s{\"size\":%u,\"rsize\":%u,\"offered\":%lu,\"ontime\":%lu,\"late\":%lu,\"missing\":%lu,\"missing_by\":{", c ? "," : "",
            sizes[c], rsizes[c], off, on, late, miss);
    bool first = true;
    for (int k = 0; k < S_N; k++)
      if (cnt[k]) {
        fprintf(f, "%s\"%s\":%lu", first ? "" : ",", sname[k], cnt[k]);
        first = false;
      }
    fprintf(f, "},");
    n = 0;
    for (u64 s = (u64)c; s < total; s += (u64)ncl)
      if (rtt[s]) v[n++] = rtt[s];
    pct(f, "rtt_us", v, n, miss);
    fprintf(f, ",");
    n = 0;
    for (u64 s = (u64)c; s < total; s += (u64)ncl)
      if (rtt[s]) v[n++] = upl[s];
    pct(f, "up_us", v, n, UINT64_MAX);
    fprintf(f, ",");
    n = 0;
    for (u64 s = (u64)c; s < total; s += (u64)ncl)
      if (rtt[s]) v[n++] = rtt[s] >= upl[s] ? rtt[s] - upl[s] + 1 : 1;
    pct(f, "down_us", v, n, UINT64_MAX);
    fprintf(f, "}");
  }
  fprintf(f, "],\"dup\":%lu,\"corrupt\":%lu,\"foreign\":%lu,\"stale\":%lu,\"reordered\":%lu,\"gen\":{", c_dup, c_corrupt, c_foreign, c_stale, c_reorder);
  u64 n = 0;
  for (u64 s = 0; s < total; s++)
    if (lag[s]) v[n++] = lag[s];
  pct(f, "lag_us", v, n, UINT64_MAX);
  fprintf(f, ",\"tx_cpu_ns\":%lu,\"rx_cpu_ns\":%lu,\"rx_sock_drops\":%lu,\"icmp_refused\":%lu,\"send_errors\":%lu}", tx_cpu, rx_cpu,
          c_rxdrops, c_econnref, c_senderr);
  if (elog_) {
    fprintf(f,
            ",\"conn\":{\"attempts\":%lu,\"ok\":%lu,\"refused\":%lu,\"timeout\":%lu,\"error\":%lu,\"broken_reset\":%lu,"
            "\"broken_eof\":%lu,\"broken_stuck\":%lu,\"truncated\":%lu,\"no_clean_eof\":%lu,\"log\":[",
            c_connects, c_conn_ok, c_conn_refused, c_conn_timeout, c_conn_other, c_broken_reset, c_broken_eof, c_broken_stuck, c_trunc,
            c_noeof);
    for (u32 i = 0; i < nelog; i++)
      fprintf(f, "%s[%.3f,%u,\"%s\"]", i ? "," : "", ((double)elog_[i].t - (double)base) / 1e6, elog_[i].conn, elog_[i].what);
    fprintf(f, "]}");
  }
  // Per interval of intended send time; done_bytes is per interval of completion.
  u64 *iw = calloc(n_iv, 8), *io = calloc(n_iv, 8), *ion = calloc(n_iv, 8), *il = calloc(n_iv, 8), *i1 = calloc(n_iv, 8);
  double *i50 = calloc(n_iv, 8), *i99 = calloc(n_iv, 8), *imx = calloc(n_iv, 8);
  for (u64 s = 0, k = 0; s < total;) {
    u64 e = base + (k + 1) * (u64)iv_ms * 1000000;
    n = 0;
    while (s < total && sched(s) < e) {
      io[k]++;
      if (lag[s] > 50000) iw[k]++;
      if (rtt[s] && st[s] == S_OK) {
        rtt[s] <= ot ? ion[k]++ : il[k]++;
        v[n++] = rtt[s];
      }
      s++;
    }
    qsort(v, n, 4, cmp32);
    i1[k] = n;
    i50[k] = P(.5);
    i99[k] = P(.99);
    imx[k] = P(1);
    if (++k == n_iv) break;
  }
#define ARR(name, fmt, x)                                                                                                       \
  fprintf(f, ",\"" name "\":[");                                                                                                \
  for (u64 k = 0; k < n_iv; k++) fprintf(f, "%s" fmt, k ? "," : "", x);                                                         \
  fprintf(f, "]")
  fprintf(f, ",\"iv_ms\":%d,\"iv\":{\"_\":0", iv_ms);
  ARR("offered", "%lu", io[k]);
  ARR("sent_5ms_late", "%lu", iw[k]);
  ARR("ontime", "%lu", ion[k]);
  ARR("late", "%lu", il[k]);
  ARR("missing", "%lu", io[k] - i1[k]);
  ARR("p50", "%.0f", i50[k]);
  ARR("p99", "%.0f", i99[k]);
  ARR("max", "%.0f", imx[k]);
  ARR("done_bytes", "%lu", done_iv[k]);
  fprintf(f, "}}\n");
  fclose(f);
}
static void dump_events(const char *p) { // little-endian u32 x 6 per message
  FILE *f = fopen(p, "wb");
  if (!f) die("open %s", p);
  for (u64 s = 0; s < total; s++) {
    u32 r[6] = {(u32)(s % flows), (u32)((sched(s) - base) / 1000), lag[s], upl[s], rtt[s], st[s]};
    fwrite(r, sizeof r, 1, f);
  }
  fclose(f);
}

static int selftest(void) { // the verifier alone; no socket, no proxy
  int bad = 0;
  u8 b[256];
  struct hdr *h = (void *)b;
  run_id = 7, svc = 3, total = 100, flows = 4;
#define T(name, want, mut)                                                                                                      \
  do {                                                                                                                          \
    hdr_make(h, 3, DOWN, 0, 7, 1, 5, 1, 2, 256, 256);                                                                           \
    memcpy(b + HLEN, pat_at(pat_off(5, DOWN), 0), 256 - HLEN);                                                                  \
    mut;                                                                                                                        \
    int v = verdict(h, 1);                                                                                                      \
    if (v == V_OK && !body_ok(b + HLEN, pat_off(h->seq, DOWN), 0, 256 - HLEN)) v = V_CORRUPT;                                   \
    printf("%s %s\n", v == want ? "ok  " : "FAIL", name);                                                                       \
    bad += v != want;                                                                                                           \
  } while (0)
  T("intact accepted", V_OK, (void)0);
  T("body bit flipped", V_CORRUPT, b[200] ^= 1);
  T("header bit flipped", V_CORRUPT, b[20] ^= 1);
  T("last byte changed", V_CORRUPT, b[255]++);
  T("request reflected as reply", V_CORRUPT, (hdr_make(h, 3, UP, 0, 7, 1, 5, 1, 2, 256, 256)));
  T("body of the request returned", V_CORRUPT, memcpy(b + HLEN, pat_at(pat_off(5, UP), 0), 256 - HLEN));
  T("body of another message", V_CORRUPT, memcpy(b + HLEN, pat_at(pat_off(9, DOWN), 0), 256 - HLEN));
  T("another run", V_STALE, (h->run = 8, h->sum = hdr_sum(h)));
  T("another service", V_FOREIGN, (h->svc = 4, h->sum = hdr_sum(h)));
  T("another flow", V_FOREIGN, (h->flow = 2, h->sum = hdr_sum(h)));
  T("sequence never sent", V_FOREIGN, (h->seq = 100, h->sum = hdr_sum(h)));
  return bad != 0;
}

static int list(char *v, u32 *o) {
  int n = 0;
  for (char *t = strtok(v, ","); t && n < MAXCL; t = strtok(NULL, ",")) o[n++] = (u32)strtoul(t, 0, 0);
  return n;
}
int main(int argc, char **argv) {
  prctl(PR_SET_TIMERSLACK, 1);
  signal(SIGPIPE, SIG_IGN);
  nofile();
  pat_init();
  if (argc < 2) die("mode?");
  if (!strcmp(argv[1], "selftest")) return selftest();
  const char *out = NULL, *events = NULL;
  int nr = 0;
  for (int i = 2; i < argc; i += 2) {
    const char *a = argv[i];
    char *v = i + 1 < argc ? argv[i + 1] : NULL;
    if (!v) die("%s needs a value", a);
    if (!strcmp(a, "--to")) to = addr(v);
    else if (!strcmp(a, "--bind")) {
      for (char *t = strtok(v, ","); t && nfrom < 64; t = strtok(NULL, ",")) {
        from[nfrom].sin_family = AF_INET;
        if (inet_pton(AF_INET, t, &from[nfrom++].sin_addr) != 1) die("bad --bind %s", t);
      }
    } else if (!strcmp(a, "--sports")) {
      sports = calloc(strlen(v) + 1, sizeof *sports);
      for (char *t = strtok(v, ","); t; t = strtok(NULL, ",")) sports[nsports++] = (u16)atoi(t);
    } else if (!strcmp(a, "--out")) out = v;
    else if (!strcmp(a, "--events")) events = v;
    else if (!strcmp(a, "--run")) run_id = (u32)strtoul(v, 0, 0);
    else if (!strcmp(a, "--svc")) svc = (u16)atoi(v);
    else if (!strcmp(a, "--flows")) flows = (u32)strtoul(v, 0, 0);
    else if (!strcmp(a, "--sizes")) ncl = list(v, sizes);
    else if (!strcmp(a, "--rsizes")) nr = list(v, rsizes);
    else if (!strcmp(a, "--ontime-us")) ontime_ns = strtoull(v, 0, 0) * 1000;
    else if (!strcmp(a, "--drain-ms")) drain_ns = strtoull(v, 0, 0) * 1000000;
    else if (!strcmp(a, "--iv-ms")) iv_ms = atoi(v);
    else if (!strcmp(a, "--start-at")) base = strtoull(v, 0, 0);
    else if (!strcmp(a, "--cpu-tx")) cpu_tx = atoi(v);
    else if (!strcmp(a, "--cpu-rx")) cpu_rx = atoi(v);
    else if (!strcmp(a, "--fifo")) prio = atoi(v);
    else if (!strcmp(a, "--read-rate")) read_rate = strtoull(v, 0, 0);
    else if (!strcmp(a, "--rcvbuf")) client_rcvbuf = atoi(v);
    else if (!strcmp(a, "--conn-timeout-ms")) conn_to = strtoull(v, 0, 0) * 1000000;
    else if (!strcmp(a, "--reply-timeout-ms")) reply_to = strtoull(v, 0, 0) * 1000000;
    else if (!strcmp(a, "--phases")) {
      double at = 0;
      for (char *t = strtok(v, ","); t && nph < MAXPH; t = strtok(NULL, ",")) {
        double r, s;
        if (sscanf(t, "%lf@%lf", &r, &s) != 2 || r <= 0) die("bad phase %s", t);
        ph[nph].rate = r, ph[nph].secs = s, ph[nph].start = (u64)(at * 1e9), ph[nph].first = total;
        ph[nph].n = (u64)(r * s);
        total += ph[nph++].n;
        at += s;
      }
      end_sched = (u64)(at * 1e9);
    } else die("unknown option %s", a);
  }
  if (!out || !nph || !nfrom || !to.sin_port) die("--to, --bind, --phases and --out are required");
  for (int i = 0; i < ncl; i++) {
    if (i >= nr) rsizes[i] = sizes[i];
    if (sizes[i] < 64 || rsizes[i] < 64) die("messages are at least 64 bytes");
  }
  if (sports && nsports < flows) die("--sports names fewer ports than there are flows");
  if (total >= 200000000ull) die("too many messages");
  lag = calloc(total + 1, 4), upl = calloc(total + 1, 4), rtt = calloc(total + 1, 4), st = calloc(total + 1, 1);
  if (!lag || !upl || !rtt || !st) die("memory");
  for (u64 i = 0; i <= total; i += 512) lag[i] = 0, upl[i] = 0, rtt[i] = 0, st[i] = 0; // fault pages in now
  if (!base) base = now_ns() + 300000000ull;
  end_sched += base;
  n_iv = (end_sched - base + drain_ns) / ((u64)iv_ms * 1000000) + 1;
  done_iv = calloc(n_iv, 8);
  churn = !strcmp(argv[1], "churn");
  if (!strcmp(argv[1], "udp")) run_udp();
  else if (churn || !strcmp(argv[1], "tcp")) run_tcp();
  else die("unknown mode %s", argv[1]);
  if (events) dump_events(events);
  report(out, argv[1]);
  return 0;
}
