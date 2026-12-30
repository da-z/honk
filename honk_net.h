#pragma once
// honk: Minimal non-blocking POSIX TCP + poll() FFI for Goose stackless coroutines.

#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#include <stdlib.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/time.h>
#ifndef __APPLE__
#include <sys/random.h>
#endif
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>

static int honk_set_nonblock(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static int64_t honk_net_listen(int64_t port) {
    signal(SIGPIPE, SIG_IGN);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    if (honk_set_nonblock(fd) < 0) { close(fd); return -1; }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) { close(fd); return -1; }
    if (listen(fd, 128) < 0) { close(fd); return -1; }
    return (int64_t)fd;
}

static int64_t honk_net_accept_nb(int64_t srv_fd) {
    struct sockaddr_in caddr;
    socklen_t clen = sizeof(caddr);
    int cfd = accept((int)srv_fd, (struct sockaddr *)&caddr, &clen);
    if (cfd < 0) return -1;
    int one = 1;
    setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    struct timeval tv;
    tv.tv_sec = 10;
    tv.tv_usec = 0;
    setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    honk_set_nonblock(cfd);
    return (int64_t)cfd;
}

// Non-blocking recv: >0 bytes read, 0 EOF, -1 EAGAIN, -2 error.
static int64_t honk_net_recv_nb(int64_t fd, sl_u8 buf) {
    ssize_t n = recv((int)fd, buf.data, (size_t)buf.len, 0);
    if (n > 0) return (int64_t)n;
    if (n == 0) return 0;
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return -1;
    return -2;
}

// Non-blocking send from offset: >0 bytes sent, -1 EAGAIN, -2 error.
static int64_t honk_net_send_nb(int64_t fd, sl_u8 buf, int64_t off) {
    if (off >= buf.len) return 0;
    ssize_t n = send((int)fd, buf.data + off, (size_t)(buf.len - off), MSG_NOSIGNAL);
    if (n > 0) return (int64_t)n;
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return -1;
    return -2;
}

// Poll-backed recv_all: reads exactly buf.len bytes with 10s timeout. Returns 0 on success, -1 on EOF/err/timeout.
static int64_t honk_net_recv_all(int64_t fd, sl_u8 buf) {
    int64_t off = 0;
    while (off < buf.len) {
        ssize_t n = recv((int)fd, buf.data + off, (size_t)(buf.len - off), 0);
        if (n > 0) {
            off += (int64_t)n;
        } else if (n == 0) {
            return -1;
        } else if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
            struct pollfd pfd;
            pfd.fd = (int)fd;
            pfd.events = POLLIN;
            pfd.revents = 0;
            int pr = poll(&pfd, 1, 10000);
            if (pr <= 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) return -1;
        } else {
            return -1;
        }
    }
    return 0;
}

// Poll-backed send_all for real-time SSE streaming with bounded 10s write timeout (returns 0 ok, -1 err/timeout).
static int64_t honk_net_send_all(int64_t fd, sl_u8 buf) {
    int64_t off = 0;
    while (off < buf.len) {
        ssize_t n = send((int)fd, buf.data + off, (size_t)(buf.len - off), MSG_NOSIGNAL);
        if (n > 0) {
            off += (int64_t)n;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
            struct pollfd pfd;
            pfd.fd = (int)fd;
            pfd.events = POLLOUT;
            pfd.revents = 0;
            int pr = poll(&pfd, 1, 10000);
            if (pr <= 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) return -1;
        } else {
            return -1;
        }
    }
    return 0;
}

// Multi-fd poll(): wants[i] = 1 (POLLIN), 2 (POLLOUT); out_ev[i] = 0 none, 1 ready, 2 hangup/err.
static int64_t honk_net_poll(sl_i64 fds, sl_i64 wants, sl_i64 out_ev, int64_t timeout_ms) {
    int64_t n = fds.len;
    if (wants.len < n) n = wants.len;
    if (out_ev.len < n) n = out_ev.len;
    if (n <= 0) return 0;
    if (n > 256) n = 256;
    struct pollfd pfds[256];
    for (int64_t i = 0; i < n; i++) {
        pfds[i].fd = (int)fds.data[i];
        pfds[i].events = (wants.data[i] == 2) ? POLLOUT : POLLIN;
        pfds[i].revents = 0;
        out_ev.data[i] = 0;
    }
    int r = poll(pfds, (nfds_t)n, (int)timeout_ms);
    if (r <= 0) return (int64_t)r;
    for (int64_t i = 0; i < n; i++) {
        short re = pfds[i].revents;
        if (re & (POLLERR | POLLNVAL)) {
            out_ev.data[i] = 2;
        } else if (re & (POLLIN | POLLOUT)) {
            out_ev.data[i] = 1;
        } else if (re & POLLHUP) {
            out_ev.data[i] = 2;
        }
    }
    return (int64_t)r;
}

static void honk_net_close(int64_t fd) {
    if (fd >= 0) close((int)fd);
}

static int64_t honk_net_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000);
}

// Cryptographically secure OS randomness (arc4random_buf on macOS, getrandom(2) on Linux). Returns 0 on success, -1 on error.
static int64_t honk_net_rand(sl_u8 out) {
#ifdef __APPLE__
    if (out.len > 0) arc4random_buf(out.data, (size_t)out.len);
    return 0;
#else
    int64_t off = 0;
    while (off < out.len) {
        ssize_t n = getrandom(out.data + off, (size_t)(out.len - off), 0);
        if (n > 0) {
            off += (int64_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            return -1;
        }
    }
    return 0;
#endif
}

// Defense-in-depth OS-jailed static file read (called AFTER AnTT honk_path_byte_safe + honk_path_seg_safe).
// Verifies realpath(joined) stays strictly inside realpath(root), rejects symlinks/non-regular files.
// Returns >=0 bytes read into `out`, -1 not found, -2 forbidden/traversal/symlink escape, -3 too large.
static int64_t honk_net_read_static(sl_u8 root, sl_u8 rel, sl_u8 out) {
    if (root.len <= 0 || root.len >= 512 || rel.len <= 0 || rel.len >= 512) return -2;
    char rbuf[512];
    char jbuf[1040];
    memcpy(rbuf, root.data, (size_t)root.len);
    rbuf[root.len] = '\0';
    char real_root[PATH_MAX];
    if (!realpath(rbuf, real_root)) return -1;

    memcpy(jbuf, real_root, strlen(real_root));
    size_t rlen = strlen(real_root);
    if (rlen + 1 + (size_t)rel.len + 1 >= sizeof(jbuf)) return -2;
    jbuf[rlen] = '/';
    memcpy(jbuf + rlen + 1, rel.data, (size_t)rel.len);
    jbuf[rlen + 1 + (size_t)rel.len] = '\0';

    char real_target[PATH_MAX];
    if (!realpath(jbuf, real_target)) return -1;
    // Strict jail prefix check: real_target must be strictly inside real_root/
    if (strncmp(real_target, real_root, rlen) != 0) return -2;
    if (real_target[rlen] != '/' && real_target[rlen] != '\0') return -2;

    int fd = open(real_target, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return (errno == ELOOP) ? -2 : -1;
    struct stat st;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) { close(fd); return -1; }
    if ((int64_t)st.st_size > out.len) { close(fd); return -3; }
    int64_t total = 0;
    while (total < (int64_t)st.st_size) {
        ssize_t n = read(fd, out.data + total, (size_t)((int64_t)st.st_size - total));
        if (n <= 0) break;
        total += (int64_t)n;
    }
    close(fd);
    return total;
}
