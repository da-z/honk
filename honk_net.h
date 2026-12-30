#pragma once
// honk: Minimal portable non-blocking TCP + epoll (Linux) / kqueue (macOS & BSD) / WSAPoll (Windows) FFI.

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <limits.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#endif

static volatile LONG honk_wsa_ready = 0;

static void honk_wsa_init(void) {
    if (InterlockedCompareExchange(&honk_wsa_ready, 1, 0) == 0) {
        WSADATA wsa;
        WSAStartup(MAKEWORD(2, 2), &wsa);
    }
}

static int honk_set_nonblock(SOCKET fd) {
    u_long mode = 1;
    return ioctlsocket(fd, FIONBIO, &mode);
}

static int64_t honk_net_listen(int64_t port) {
    honk_wsa_init();
    SOCKET fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (fd == INVALID_SOCKET) return -1;
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&opt, sizeof(opt));
    if (honk_set_nonblock(fd) != 0) { closesocket(fd); return -1; }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) { closesocket(fd); return -1; }
    if (listen(fd, 4096) != 0) { closesocket(fd); return -1; }
    return (int64_t)fd;
}

static int64_t honk_net_accept_nb(int64_t srv_fd) {
    struct sockaddr_in caddr;
    int clen = (int)sizeof(caddr);
    SOCKET cfd = accept((SOCKET)srv_fd, (struct sockaddr *)&caddr, &clen);
    if (cfd == INVALID_SOCKET) return -1;
    int one = 1;
    setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
    if (honk_set_nonblock(cfd) != 0) { closesocket(cfd); return -1; }
    return (int64_t)cfd;
}

// Per-worker dynamic WSAPoll loop handle (supports thousands of concurrent sockets on Windows)
typedef struct {
    WSAPOLLFD *pfds;
    int64_t len;
    int64_t cap;
} HonkWinLoop;

static int64_t honk_loop_create(void) {
    honk_wsa_init();
    HonkWinLoop *lp = (HonkWinLoop *)calloc(1, sizeof(HonkWinLoop));
    if (!lp) return -1;
    lp->cap = 256;
    lp->pfds = (WSAPOLLFD *)calloc((size_t)lp->cap, sizeof(WSAPOLLFD));
    if (!lp->pfds) { free(lp); return -1; }
    return (int64_t)(uintptr_t)lp;
}

static int64_t honk_loop_add(int64_t lp_h, int64_t fd, int64_t want_write) {
    if (lp_h <= 0) return -1;
    HonkWinLoop *lp = (HonkWinLoop *)(uintptr_t)lp_h;
    if (lp->len >= lp->cap) {
        int64_t ncap = lp->cap * 2;
        WSAPOLLFD *np = (WSAPOLLFD *)realloc(lp->pfds, (size_t)ncap * sizeof(WSAPOLLFD));
        if (!np) return -1;
        lp->pfds = np;
        lp->cap = ncap;
    }
    lp->pfds[lp->len].fd = (SOCKET)fd;
    lp->pfds[lp->len].events = (SHORT)(POLLRDNORM | (want_write ? POLLWRNORM : 0));
    lp->pfds[lp->len].revents = 0;
    lp->len++;
    return 0;
}

static int64_t honk_loop_mod(int64_t lp_h, int64_t fd, int64_t want_write) {
    if (lp_h <= 0) return -1;
    HonkWinLoop *lp = (HonkWinLoop *)(uintptr_t)lp_h;
    SOCKET s = (SOCKET)fd;
    for (int64_t i = 0; i < lp->len; i++) {
        if (lp->pfds[i].fd == s) {
            lp->pfds[i].events = (SHORT)(POLLRDNORM | (want_write ? POLLWRNORM : 0));
            return 0;
        }
    }
    return -1;
}

static void honk_loop_del(int64_t lp_h, int64_t fd) {
    if (lp_h <= 0) return;
    HonkWinLoop *lp = (HonkWinLoop *)(uintptr_t)lp_h;
    SOCKET s = (SOCKET)fd;
    for (int64_t i = 0; i < lp->len; i++) {
        if (lp->pfds[i].fd == s) {
            lp->pfds[i] = lp->pfds[lp->len - 1];
            lp->len--;
            return;
        }
    }
}

static int64_t honk_loop_wait(int64_t lp_h, sl_i64 out_fds, sl_i64 out_ev, int64_t timeout_ms) {
    if (lp_h <= 0) return -1;
    HonkWinLoop *lp = (HonkWinLoop *)(uintptr_t)lp_h;
    int64_t cap = out_fds.len < out_ev.len ? out_fds.len : out_ev.len;
    if (cap <= 0 || lp->len <= 0) return 0;
    int r = WSAPoll(lp->pfds, (ULONG)lp->len, (INT)timeout_ms);
    if (r <= 0) return (int64_t)r;
    int64_t out_n = 0;
    for (int64_t i = 0; i < lp->len && out_n < cap; i++) {
        SHORT re = lp->pfds[i].revents;
        if (re == 0) continue;
        int64_t m = 0;
        if (re & POLLRDNORM) m |= 1;
        if (re & POLLWRNORM) m |= 2;
        if (re & (POLLERR | POLLHUP | POLLNVAL)) m |= 4;
        out_fds.data[out_n] = (int64_t)lp->pfds[i].fd;
        out_ev.data[out_n] = m;
        out_n++;
    }
    return out_n;
}

static void honk_loop_close(int64_t lp_h) {
    if (lp_h <= 0) return;
    HonkWinLoop *lp = (HonkWinLoop *)(uintptr_t)lp_h;
    free(lp->pfds);
    free(lp);
}

static int64_t honk_net_recv_nb(int64_t fd, sl_u8 buf) {
    int n = recv((SOCKET)fd, (char *)buf.data, (int)buf.len, 0);
    if (n > 0) return (int64_t)n;
    if (n == 0) return 0;
    int e = WSAGetLastError();
    if (e == WSAEWOULDBLOCK || e == WSAEINTR) return -1;
    return -2;
}

static int64_t honk_net_send_nb(int64_t fd, sl_u8 buf, int64_t off) {
    if (off >= buf.len) return 0;
    int n = send((SOCKET)fd, (const char *)(buf.data + off), (int)(buf.len - off), 0);
    if (n > 0) return (int64_t)n;
    int e = WSAGetLastError();
    if (e == WSAEWOULDBLOCK || e == WSAEINTR) return -1;
    return -2;
}

static int64_t honk_net_recv_all(int64_t fd, sl_u8 buf) {
    int64_t off = 0;
    while (off < buf.len) {
        int n = recv((SOCKET)fd, (char *)(buf.data + off), (int)(buf.len - off), 0);
        if (n > 0) {
            off += (int64_t)n;
        } else if (n == 0) {
            return -1;
        } else {
            int e = WSAGetLastError();
            if (e == WSAEWOULDBLOCK || e == WSAEINTR) {
                WSAPOLLFD pfd;
                pfd.fd = (SOCKET)fd;
                pfd.events = POLLRDNORM;
                pfd.revents = 0;
                int pr = WSAPoll(&pfd, 1, 10000);
                if (pr <= 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) return -1;
            } else {
                return -1;
            }
        }
    }
    return 0;
}

static int64_t honk_net_send_all(int64_t fd, sl_u8 buf) {
    int64_t off = 0;
    while (off < buf.len) {
        int n = send((SOCKET)fd, (const char *)(buf.data + off), (int)(buf.len - off), 0);
        if (n > 0) {
            off += (int64_t)n;
        } else {
            int e = WSAGetLastError();
            if (e == WSAEWOULDBLOCK || e == WSAEINTR) {
                WSAPOLLFD pfd;
                pfd.fd = (SOCKET)fd;
                pfd.events = POLLWRNORM;
                pfd.revents = 0;
                int pr = WSAPoll(&pfd, 1, 10000);
                if (pr <= 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) return -1;
            } else {
                return -1;
            }
        }
    }
    return 0;
}

static int64_t honk_net_poll(sl_i64 fds, sl_i64 wants, sl_i64 out_ev, int64_t timeout_ms) {
    int64_t n = fds.len;
    if (wants.len < n) n = wants.len;
    if (out_ev.len < n) n = out_ev.len;
    if (n <= 0) return 0;
    if (n > 256) n = 256;
    WSAPOLLFD pfds[256];
    for (int64_t i = 0; i < n; i++) {
        pfds[i].fd = (SOCKET)fds.data[i];
        pfds[i].events = (SHORT)((wants.data[i] == 2) ? POLLWRNORM : POLLRDNORM);
        pfds[i].revents = 0;
        out_ev.data[i] = 0;
    }
    int r = WSAPoll(pfds, (ULONG)n, (INT)timeout_ms);
    if (r <= 0) return (int64_t)r;
    for (int64_t i = 0; i < n; i++) {
        SHORT re = pfds[i].revents;
        if (re & (POLLERR | POLLNVAL)) out_ev.data[i] = 2;
        else if (re & (POLLRDNORM | POLLWRNORM)) out_ev.data[i] = 1;
        else if (re & POLLHUP) out_ev.data[i] = 2;
    }
    return (int64_t)r;
}

static void honk_net_close(int64_t fd) {
    if (fd >= 0) closesocket((SOCKET)fd);
}

static int64_t honk_net_now_ms(void) {
    return (int64_t)GetTickCount64();
}

// Cryptographically secure Windows OS randomness via BCryptGenRandom (loaded dynamically from bcrypt.dll).
typedef LONG (WINAPI *honk_bcrypt_gen_random_fn)(void *, unsigned char *, unsigned long, unsigned long);

static int64_t honk_net_rand(sl_u8 out) {
    if (out.len <= 0) return 0;
    HMODULE hmod = LoadLibraryA("bcrypt.dll");
    if (!hmod) return -1;
    honk_bcrypt_gen_random_fn fn = (honk_bcrypt_gen_random_fn)(void *)GetProcAddress(hmod, "BCryptGenRandom");
    if (!fn) return -1;
    // BCRYPT_USE_SYSTEM_PREFERRED_RNG = 0x00000002
    LONG st = fn(NULL, (unsigned char *)out.data, (unsigned long)out.len, 0x00000002UL);
    return (st == 0) ? 0 : -1;
}

static int64_t honk_net_read_static(sl_u8 root, sl_u8 rel, sl_u8 out) {
    if (root.len <= 0 || root.len >= 512 || rel.len <= 0 || rel.len >= 512) return -2;
    char rbuf[512];
    char jbuf[1040];
    memcpy(rbuf, root.data, (size_t)root.len);
    rbuf[root.len] = '\0';
    char real_root[MAX_PATH];
    if (!_fullpath(real_root, rbuf, MAX_PATH)) return -1;
    size_t rlen = strlen(real_root);
    if (rlen + 1 + (size_t)rel.len + 1 >= sizeof(jbuf)) return -2;
    memcpy(jbuf, real_root, rlen);
    jbuf[rlen] = '\\';
    for (int64_t i = 0; i < rel.len; i++) {
        jbuf[rlen + 1 + (size_t)i] = (rel.data[i] == '/') ? '\\' : (char)rel.data[i];
    }
    jbuf[rlen + 1 + (size_t)rel.len] = '\0';
    char real_target[MAX_PATH];
    if (!_fullpath(real_target, jbuf, MAX_PATH)) return -1;
    if (_strnicmp(real_target, real_root, rlen) != 0) return -2;
    if (real_target[rlen] != '\\' && real_target[rlen] != '\0') return -2;
    DWORD attrs = GetFileAttributesA(real_target);
    if (attrs == INVALID_FILE_ATTRIBUTES) return -1;
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) return -2; // reject symlinks & junctions
    if (attrs & FILE_ATTRIBUTE_DIRECTORY) return -1;
    FILE *fp = fopen(real_target, "rb");
    if (!fp) return -1;
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return -1; }
    long sz = ftell(fp);
    if (sz < 0) { fclose(fp); return -1; }
    if ((int64_t)sz > out.len) { fclose(fp); return -3; }
    fseek(fp, 0, SEEK_SET);
    size_t nr = fread(out.data, 1, (size_t)sz, fp);
    fclose(fp);
    return (int64_t)nr;
}

#else
// ---- POSIX: Linux (epoll), macOS & FreeBSD (kqueue) ----

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/time.h>
#ifdef __linux__
#include <sys/epoll.h>
#include <sys/random.h>
#elif defined(__APPLE__) || defined(__FreeBSD__)
#include <sys/event.h>
#endif
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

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
#ifdef SO_REUSEPORT
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &opt, sizeof(opt));
#endif
    if (honk_set_nonblock(fd) < 0) { close(fd); return -1; }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) { close(fd); return -1; }
    if (listen(fd, 4096) < 0) { close(fd); return -1; }
    return (int64_t)fd;
}

static int64_t honk_net_accept_nb(int64_t srv_fd) {
    struct sockaddr_in caddr;
    socklen_t clen = sizeof(caddr);
    int cfd = accept((int)srv_fd, (struct sockaddr *)&caddr, &clen);
    if (cfd < 0) return -1;
    int one = 1;
    setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
#ifdef SO_NOSIGPIPE
    setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    if (honk_set_nonblock(cfd) < 0) { close(cfd); return -1; }
    return (int64_t)cfd;
}

// ---- Portable O(1) Event Loop: epoll (Linux) / kqueue (macOS/BSD) ----
// ev_mask: 1 = readable, 2 = writable, 4 = err/hup.

static int64_t honk_loop_create(void) {
#ifdef __linux__
    return (int64_t)epoll_create1(EPOLL_CLOEXEC);
#elif defined(__APPLE__) || defined(__FreeBSD__)
    return (int64_t)kqueue();
#else
    return -1;
#endif
}

static int64_t honk_loop_add(int64_t lp, int64_t fd, int64_t want_write) {
#ifdef __linux__
    struct epoll_event ev;
    ev.events = EPOLLIN | EPOLLRDHUP | (want_write ? EPOLLOUT : 0);
    ev.data.fd = (int)fd;
    return (int64_t)epoll_ctl((int)lp, EPOLL_CTL_ADD, (int)fd, &ev);
#elif defined(__APPLE__) || defined(__FreeBSD__)
    struct kevent kev[2];
    int n = 0;
    EV_SET(&kev[n++], (uintptr_t)fd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, NULL);
    if (want_write) {
        EV_SET(&kev[n++], (uintptr_t)fd, EVFILT_WRITE, EV_ADD | EV_ENABLE, 0, 0, NULL);
    }
    return (int64_t)kevent((int)lp, kev, n, NULL, 0, NULL);
#else
    (void)lp; (void)fd; (void)want_write; return -1;
#endif
}

static int64_t honk_loop_mod(int64_t lp, int64_t fd, int64_t want_write) {
#ifdef __linux__
    struct epoll_event ev;
    ev.events = EPOLLIN | EPOLLRDHUP | (want_write ? EPOLLOUT : 0);
    ev.data.fd = (int)fd;
    return (int64_t)epoll_ctl((int)lp, EPOLL_CTL_MOD, (int)fd, &ev);
#elif defined(__APPLE__) || defined(__FreeBSD__)
    struct kevent kev;
    EV_SET(&kev, (uintptr_t)fd, EVFILT_WRITE, want_write ? (EV_ADD | EV_ENABLE) : EV_DELETE, 0, 0, NULL);
    return (int64_t)kevent((int)lp, &kev, 1, NULL, 0, NULL);
#else
    (void)lp; (void)fd; (void)want_write; return -1;
#endif
}

static void honk_loop_del(int64_t lp, int64_t fd) {
#ifdef __linux__
    epoll_ctl((int)lp, EPOLL_CTL_DEL, (int)fd, NULL);
#elif defined(__APPLE__) || defined(__FreeBSD__)
    struct kevent kev[2];
    EV_SET(&kev[0], (uintptr_t)fd, EVFILT_READ, EV_DELETE, 0, 0, NULL);
    EV_SET(&kev[1], (uintptr_t)fd, EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
    kevent((int)lp, kev, 2, NULL, 0, NULL);
#else
    (void)lp; (void)fd;
#endif
}

static int64_t honk_loop_wait(int64_t lp, sl_i64 out_fds, sl_i64 out_ev, int64_t timeout_ms) {
    int64_t cap = out_fds.len < out_ev.len ? out_fds.len : out_ev.len;
    if (cap <= 0) return 0;
    if (cap > 256) cap = 256;
#ifdef __linux__
    struct epoll_event evs[256];
    int n = epoll_wait((int)lp, evs, (int)cap, (int)timeout_ms);
    if (n <= 0) return (int64_t)n;
    for (int i = 0; i < n; i++) {
        out_fds.data[i] = (int64_t)evs[i].data.fd;
        int64_t m = 0;
        uint32_t e = evs[i].events;
        if (e & EPOLLIN) m |= 1;
        if (e & EPOLLOUT) m |= 2;
        if (e & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) m |= 4;
        out_ev.data[i] = m;
    }
    return (int64_t)n;
#elif defined(__APPLE__) || defined(__FreeBSD__)
    struct kevent evs[256];
    struct timespec ts;
    struct timespec *tsp = NULL;
    if (timeout_ms >= 0) {
        ts.tv_sec = timeout_ms / 1000;
        ts.tv_nsec = (timeout_ms % 1000) * 1000000;
        tsp = &ts;
    }
    int n = kevent((int)lp, NULL, 0, evs, (int)cap, tsp);
    if (n <= 0) return (int64_t)n;
    for (int i = 0; i < n; i++) {
        out_fds.data[i] = (int64_t)evs[i].ident;
        int64_t m = 0;
        if (evs[i].filter == EVFILT_READ) m |= 1;
        if (evs[i].filter == EVFILT_WRITE) m |= 2;
        if (evs[i].flags & (EV_EOF | EV_ERROR)) m |= 4;
        out_ev.data[i] = m;
    }
    return (int64_t)n;
#else
    (void)lp; (void)timeout_ms; return -1;
#endif
}

static void honk_loop_close(int64_t lp) {
    if (lp >= 0) close((int)lp);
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

// Cryptographically secure OS randomness (arc4random_buf on macOS/FreeBSD, getrandom(2) on Linux). Returns 0 on success, -1 on error.
static int64_t honk_net_rand(sl_u8 out) {
#if defined(__APPLE__) || defined(__FreeBSD__)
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
#endif
