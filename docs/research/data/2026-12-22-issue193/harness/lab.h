// Shared by gen.c (load generator) and sink.c (receiver) of the #167 laboratory.
//
// Every message carries a header naming its run, service, flow and sequence
// number, a checksum over that header, and a body cut from a fixed
// pseudo-random pattern at an offset derived from the sequence number and the
// direction. So the reader decides for each message, without shared state,
// whether it is intact, whose it is, and which direction it travelled.
// Clocks: CLOCK_MONOTONIC, one guest, shared by all network namespaces, so
// one-way times are differences of one clock.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;

#define MAGIC 0x31367a4cu
enum { UP = 1, DOWN = 2 };
enum { F_CLOSE = 1 }; // the receiver closes the TCP connection after its reply

struct hdr {
  u32 magic;
  u16 svc;
  u8 dir;
  u8 flags;
  u32 run;
  u32 flow;
  u64 seq;
  u64 t_int;  // intended send time (ns), from the open-loop schedule
  u64 t_sink; // when the receiver had the whole request (replies only)
  u32 len;    // whole message, header included
  u32 rlen;   // reply length asked for, header included
  u64 sum;
};
#define HLEN ((u32)sizeof(struct hdr))
_Static_assert(sizeof(struct hdr) == 56, "header layout");

static inline u64 now_ns(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return (u64)t.tv_sec * 1000000000ull + (u64)t.tv_nsec;
}
static inline u64 cpu_ns(void) {
  struct timespec t;
  clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t);
  return (u64)t.tv_sec * 1000000000ull + (u64)t.tv_nsec;
}
static inline u64 mix(u64 x) { // splitmix64
  x += 0x9e3779b97f4a7c15ull;
  x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ull;
  x = (x ^ (x >> 27)) * 0x94d049bb133111ebull;
  return x ^ (x >> 31);
}
static inline u64 hdr_sum(const struct hdr *h) {
  u64 w[6], s = 0x7a6c34; // six words before `sum`
  memcpy(w, h, sizeof w);
  for (int i = 0; i < 6; i++) s = mix(s ^ w[i]);
  return s;
}

#define PAT_SPAN (1u << 20)
#define PAT_MAX (64u << 20) // longest message
static u8 *pat; // PAT_SPAN + 1 MiB; long bodies wrap by re-reading in chunks
static inline void pat_init(void) {
  pat = malloc(PAT_SPAN * 2);
  if (!pat) abort();
  for (u32 i = 0; i < PAT_SPAN; i += 8) {
    u64 v = mix(i * 0x9e37ull + 167);
    memcpy(pat + i, &v, 8);
  }
  memcpy(pat + PAT_SPAN, pat, PAT_SPAN);
}
static inline u32 pat_off(u64 seq, u8 dir) { return (u32)(mix(seq * 4 + dir) % PAT_SPAN) & ~7u; }
// The body byte at position p of message (seq,dir) is pat[(off + p) % SPAN].
// Returns a pointer valid for at least min(n, SPAN) bytes from there.
static inline const u8 *pat_at(u32 off, u64 p) { return pat + (off + p) % PAT_SPAN; }

static inline void hdr_make(struct hdr *h, u16 svc, u8 dir, u8 flags, u32 run, u32 flow, u64 seq, u64 t_int,
                            u64 t_sink, u32 len, u32 rlen) {
  *h = (struct hdr){MAGIC, svc, dir, flags, run, flow, seq, t_int, t_sink, len, rlen, 0};
  h->sum = hdr_sum(h);
}
static inline bool hdr_ok(const struct hdr *h) {
  return h->magic == MAGIC && h->sum == hdr_sum(h) && h->len >= HLEN && h->len <= PAT_MAX;
}
static inline bool body_ok(const u8 *b, u32 off, u64 p, u64 n) { // n <= PAT_SPAN
  return memcmp(b, pat_at(off, p), n) == 0;
}

static inline void die(const char *f, ...) {
  va_list a;
  va_start(a, f);
  vfprintf(stderr, f, a);
  va_end(a);
  fprintf(stderr, " (%s)\n", strerror(errno));
  exit(3);
}
static inline struct sockaddr_in addr(const char *s) { // IP:PORT
  char b[64];
  struct sockaddr_in a = {.sin_family = AF_INET};
  snprintf(b, sizeof b, "%s", s);
  char *c = strrchr(b, ':');
  if (!c) die("bad address %s", s);
  *c = 0;
  a.sin_port = htons((u16)atoi(c + 1));
  if (inet_pton(AF_INET, b, &a.sin_addr) != 1) die("bad address %s", s);
  return a;
}
static inline void pin(int cpu) {
  if (cpu < 0) return;
  cpu_set_t s;
  CPU_ZERO(&s);
  CPU_SET(cpu, &s);
  if (sched_setaffinity(0, sizeof s, &s)) die("affinity %d", cpu);
}
static inline void fifo(int prio) {
  if (prio <= 0) return;
  struct sched_param p = {.sched_priority = prio};
  if (sched_setscheduler(0, SCHED_FIFO, &p)) die("SCHED_FIFO");
}
static inline void nofile(void) {
  struct rlimit r;
  getrlimit(RLIMIT_NOFILE, &r);
  r.rlim_cur = r.rlim_max;
  setrlimit(RLIMIT_NOFILE, &r);
}
static inline void sockbuf(int fd, int bytes) { // needs CAP_NET_ADMIN; the harness runs as root
  if (setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &bytes, sizeof bytes) ||
      setsockopt(fd, SOL_SOCKET, SO_SNDBUFFORCE, &bytes, sizeof bytes))
    die("SO_*BUFFORCE");
}
static inline u32 sock_drops(int fd) { // datagrams this socket's own queue refused
  u32 m[16] = {0};
  socklen_t l = sizeof m;
  if (getsockopt(fd, SOL_SOCKET, SO_MEMINFO, m, &l)) return 0;
  return m[8]; // SK_MEMINFO_DROPS
}
