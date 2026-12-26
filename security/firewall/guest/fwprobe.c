// SPDX-License-Identifier: MPL-2.0
/* fwprobe: tiny static network probe for the WCOS firewall guest check (Security, S4).
   Replaces busybox nc, which has no UDP support in this initramfs.
     fwprobe udpsend <ip> <port>            send one datagram; prints errno/strerror; exit 1 on error (e.g. EPERM), 2 bad args
     fwprobe udprecv <port> <secs>          listen <secs> seconds; writes ONLY received payload bytes to stdout,
                                           diagnostics to stderr; exit 0 if something arrived, 1 if nothing, 2 on error
     fwprobe tcpconnect <ip> <port> <secs>  non-blocking connect with timeout; prints result + elapsed ms;
                                           exit 0 connected, 1 error (errno printed), 2 bad args, 3 timeout
   Build: gcc -static -O2 -Wall -Wextra -o fwprobe fwprobe.c
*/
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <math.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <time.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#define FWPROBE_MAX_SECS 3600
#define FWPROBE_RECV_BUF 2048
#define FWPROBE_MAX_DGRAMS 100000
_Static_assert(FWPROBE_MAX_SECS >= 1 && FWPROBE_MAX_SECS <= 86400, "FWPROBE_MAX_SECS out of range");
_Static_assert(FWPROBE_RECV_BUF >= 512 && FWPROBE_RECV_BUF <= 65536, "FWPROBE_RECV_BUF out of range");
_Static_assert(FWPROBE_MAX_DGRAMS >= 1 && FWPROBE_MAX_DGRAMS <= 1000000, "FWPROBE_MAX_DGRAMS out of range");

static double now_ms(void) {
  struct timespec t;
  if (clock_gettime(CLOCK_MONOTONIC, &t) != 0) return -1.0;
  return (double)t.tv_sec * 1000.0 + (double)t.tv_nsec / 1e6;
}

static int valid_ip_arg(const char *ip) {
  size_t i;
  if (!ip || ip[0] == '\0') return 0;
  for (i = 0; ip[i] != '\0'; i++) {
    unsigned char ch = (unsigned char)ip[i];
    if (i >= 15 || !((ch >= '0' && ch <= '9') || ch == '.')) return 0;
  }
  return 1;
}

static int set_cloexec(int fd) {
  int flags = fcntl(fd, F_GETFD, 0);
  if (flags < 0) return -1;
  return fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
}

static int parse_bounded_int(const char *s, int lo, int hi, int *out) {
  char *end = NULL;
  long val;
  if (!s || s[0] < '0' || s[0] > '9') return 0;
  errno = 0;
  val = strtol(s, &end, 10);
  if (errno != 0 || end == s || *end != '\0' || val < lo || val > hi) return 0;
  *out = (int)val;
  return 1;
}

static int parse_bounded_secs(const char *s, double *out) {
  char *end = NULL;
  double val;
  if (!s || s[0] < '0' || s[0] > '9') return 0;
  errno = 0;
  val = strtod(s, &end);
  if (errno != 0 || end == s || *end != '\0' || !isfinite(val) || val <= 0.0 || val > (double)FWPROBE_MAX_SECS) {
    return 0;
  }
  *out = val;
  return 1;
}

static int udpsend(const char *ip, int port) {
  struct sockaddr_in a;
  if (!valid_ip_arg(ip)) {
    fprintf(stderr, "udpsend: bad ip\n");
    return 2;
  }
  memset(&a, 0, sizeof a);
  a.sin_family = AF_INET;
  a.sin_port = htons((uint16_t)port);
  if (inet_pton(AF_INET, ip, &a.sin_addr) != 1) {
    printf("udpsend: bad ip %s\n", ip);
    return 2;
  }
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  if (s >= 0 && set_cloexec(s) < 0) { close(s); s = -1; }
  if (s < 0) {
    printf("udpsend: socket errno=%d (%s)\n", errno, strerror(errno));
    return 2;
  }
  ssize_t n;
  do {
    n = sendto(s, "wcos-fwprobe", 13, 0, (struct sockaddr *)&a, sizeof a);
  } while (n < 0 && errno == EINTR);
  int e = errno;
  close(s);
  if (n < 0) {
    printf("udpsend %s:%d -> errno=%d (%s)\n", ip, port, e, strerror(e));
    return 1;
  }
  printf("udpsend %s:%d -> sent %zd bytes\n", ip, port, n);
  return 0;
}

static int udprecv(int port, int secs) {
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  struct sockaddr_in a;
  memset(&a, 0, sizeof a);
  if (s >= 0 && set_cloexec(s) < 0) { close(s); s = -1; }
  if (s < 0) {
    fprintf(stderr, "udprecv: socket errno=%d (%s)\n", errno, strerror(errno));
    return 2;
  }
  a.sin_family = AF_INET;
  a.sin_port = htons((uint16_t)port);
  a.sin_addr.s_addr = htonl(INADDR_ANY);
  if (bind(s, (struct sockaddr *)&a, sizeof a) < 0) {
    fprintf(stderr, "udprecv: bind errno=%d (%s)\n", errno, strerror(errno));
    close(s);
    return 2;
  }
  double t0 = now_ms();
  if (t0 < 0.0) {
    fprintf(stderr, "udprecv: clock_gettime failed\n");
    close(s);
    return 2;
  }
  double end = t0 + (double)secs * 1000.0;
  int got = 0;
  char b[FWPROBE_RECV_BUF];
  while (got < FWPROBE_MAX_DGRAMS) {
    double now = now_ms();
    if (now < 0.0) {
      fprintf(stderr, "udprecv: clock_gettime failed\n");
      close(s);
      return 2;
    }
    double left = end - now;
    if (left <= 0.0) break;
    int wait_ms = (left > 60000.0) ? 60000 : ((int)left + 1);
    struct pollfd p = {s, POLLIN, 0};
    int r = poll(&p, 1, wait_ms);
    if (r < 0) {
      if (errno == EINTR) continue;
      fprintf(stderr, "udprecv: poll errno=%d (%s)\n", errno, strerror(errno));
      close(s);
      return 2;
    }
    if (r == 0) continue;
    ssize_t n = recv(s, b, sizeof b, 0);
    if (n < 0) {
      if (errno == EINTR) continue;
      fprintf(stderr, "udprecv: recv errno=%d (%s)\n", errno, strerror(errno));
      continue;
    }
    if (n > 0) {
      if (fwrite(b, 1, (size_t)n, stdout) != (size_t)n) {
        fprintf(stderr, "udprecv: stdout write failed\n");
        close(s);
        return 2;
      }
      got++;
    }
  }
  if (fflush(stdout) != 0) {
    fprintf(stderr, "udprecv: stdout flush failed\n");
    close(s);
    return 2;
  }
  fprintf(stderr, "udprecv port %d: %d datagram(s) in %d s\n", port, got, secs);
  close(s);
  return got ? 0 : 1;
}

static int tcpconnect(const char *ip, int port, double secs) {
  struct sockaddr_in a;
  if (!valid_ip_arg(ip)) {
    fprintf(stderr, "tcpconnect: bad ip\n");
    return 2;
  }
  memset(&a, 0, sizeof a);
  a.sin_family = AF_INET;
  a.sin_port = htons((uint16_t)port);
  if (inet_pton(AF_INET, ip, &a.sin_addr) != 1) {
    printf("tcpconnect: bad ip %s\n", ip);
    return 2;
  }
  int s = socket(AF_INET, SOCK_STREAM, 0);
  if (s >= 0 && set_cloexec(s) < 0) { close(s); s = -1; }
  if (s < 0) {
    printf("tcpconnect: socket errno=%d (%s)\n", errno, strerror(errno));
    return 2;
  }
  int fl = fcntl(s, F_GETFL, 0);
  if (fl < 0 || fcntl(s, F_SETFL, fl | O_NONBLOCK) < 0) {
    printf("tcpconnect: fcntl errno=%d (%s)\n", errno, strerror(errno));
    close(s);
    return 2;
  }
  double t0 = now_ms();
  if (t0 < 0.0) {
    printf("tcpconnect: clock_gettime failed\n");
    close(s);
    return 2;
  }
  double end = t0 + secs * 1000.0;
  int r = connect(s, (struct sockaddr *)&a, sizeof a);
  int e = errno;
  if (r < 0 && e == EINPROGRESS) {
    for (;;) {
      double now = now_ms();
      if (now < 0.0) {
        printf("tcpconnect: clock_gettime failed\n");
        close(s);
        return 2;
      }
      double left = end - now;
      if (left <= 0.0) {
        printf("tcpconnect %s:%d -> timeout after %.0f ms\n", ip, port, now - t0);
        close(s);
        return 3;
      }
      int wait_ms = (left > 60000.0) ? 60000 : ((int)left + 1);
      struct pollfd p = {s, POLLOUT, 0};
      r = poll(&p, 1, wait_ms);
      if (r < 0) {
        if (errno == EINTR) continue;
        e = errno;
        r = -1;
        break;
      }
      if (r == 0) continue;
      socklen_t l = sizeof e;
      if (getsockopt(s, SOL_SOCKET, SO_ERROR, &e, &l) < 0) {
        e = errno;
      }
      r = e ? -1 : 0;
      break;
    }
  }
  double dt = now_ms() - t0;
  close(s);
  if (r < 0) {
    printf("tcpconnect %s:%d -> errno=%d (%s) after %.0f ms\n", ip, port, e, strerror(e), dt);
    return 1;
  }
  printf("tcpconnect %s:%d -> connected after %.0f ms\n", ip, port, dt);
  return 0;
}

int main(int c, char **v) {
  int port = 0;
  int secs_i = 0;
  double secs_d = 0.0;
  int i;
  if (c < 1 || !v) return 2;
  for (i = 0; i < c; i++) {
    if (!v[i]) return 2;
  }
  if (c == 4 && !strcmp(v[1], "udpsend")) {
    if (!parse_bounded_int(v[3], 1, 65535, &port)) {
      fprintf(stderr, "fwprobe: invalid port\n");
      return 2;
    }
    return udpsend(v[2], port);
  }
  if (c == 4 && !strcmp(v[1], "udprecv")) {
    if (!parse_bounded_int(v[2], 1, 65535, &port) || !parse_bounded_int(v[3], 1, FWPROBE_MAX_SECS, &secs_i)) {
      fprintf(stderr, "fwprobe: invalid udprecv args\n");
      return 2;
    }
    return udprecv(port, secs_i);
  }
  if (c == 5 && !strcmp(v[1], "tcpconnect")) {
    if (!parse_bounded_int(v[3], 1, 65535, &port) || !parse_bounded_secs(v[4], &secs_d)) {
      fprintf(stderr, "fwprobe: invalid tcpconnect args\n");
      return 2;
    }
    return tcpconnect(v[2], port, secs_d);
  }
  fprintf(stderr, "usage: fwprobe udpsend <ip> <port> | udprecv <port> <secs> | tcpconnect <ip> <port> <secs>\n");
  return 2;
}
