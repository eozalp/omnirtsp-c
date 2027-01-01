#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "platform.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <ctype.h>
#include <time.h>
#include <errno.h>
#include <sys/stat.h>

#ifdef _WIN32
  #include <direct.h>
  #include <iphlpapi.h>
  #include <process.h>
  #include <io.h>
  #pragma comment(lib, "ws2_32.lib")
  #pragma comment(lib, "iphlpapi.lib")
#else
  #include <sys/time.h>
  #include <sys/statvfs.h>
  #include <dirent.h>
  #include <fcntl.h>
  #include <signal.h>
  #include <poll.h>
  #include <ifaddrs.h>
  #include <net/if.h>
  #include <netinet/tcp.h>
#endif

static omni_mutex_t g_log_lock;
static bool g_log_lock_init = false;
static char g_log_ring[OMNI_LOG_RING_CAP][OMNI_LOG_LINE_MAX];
static int g_log_head = 0;
static int g_log_count = 0;

bool omni_platform_init(void) {
    if (!g_log_lock_init) {
        omni_mutex_init(&g_log_lock);
        g_log_lock_init = true;
    }
#ifdef _WIN32
    WSADATA wsa;
    return WSAStartup(MAKEWORD(2, 2), &wsa) == 0;
#else
    signal(SIGPIPE, SIG_IGN);
    return true;
#endif
}

void omni_platform_cleanup(void) {
#ifdef _WIN32
    WSACleanup();
#endif
    if (g_log_lock_init) {
        omni_mutex_destroy(&g_log_lock);
        g_log_lock_init = false;
    }
}

void omni_log(const char *tag, const char *fmt, ...) {
    char msg[OMNI_LOG_LINE_MAX - 24];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    time_t secs = time(NULL);
    struct tm lt;
#ifdef _WIN32
    localtime_s(&lt, &secs);
#else
    localtime_r(&secs, &lt);
#endif
    char line[OMNI_LOG_LINE_MAX];
    snprintf(line, sizeof(line), "[%02d:%02d:%02d] [%s] %s",
             lt.tm_hour, lt.tm_min, lt.tm_sec, (tag && tag[0]) ? tag : "SYS", msg);

    if (g_log_lock_init) omni_mutex_lock(&g_log_lock);
    int idx = (g_log_head + g_log_count) % OMNI_LOG_RING_CAP;
    if (g_log_count < OMNI_LOG_RING_CAP) {
        g_log_count++;
    } else {
        g_log_head = (g_log_head + 1) % OMNI_LOG_RING_CAP;
    }
    omni_strlcpy(g_log_ring[idx], line, sizeof(g_log_ring[idx]));
    if (g_log_lock_init) omni_mutex_unlock(&g_log_lock);

#ifndef _WIN32
    printf("%s\n", line);
    fflush(stdout);
#endif
}

int omni_log_get_lines(char out_lines[][OMNI_LOG_LINE_MAX], int max_lines) {
    if (!out_lines || max_lines <= 0) return 0;
    if (g_log_lock_init) omni_mutex_lock(&g_log_lock);
    int n = g_log_count < max_lines ? g_log_count : max_lines;
    int start = (g_log_head + (g_log_count - n)) % OMNI_LOG_RING_CAP;
    for (int i = 0; i < n; i++) {
        omni_strlcpy(out_lines[i], g_log_ring[(start + i) % OMNI_LOG_RING_CAP], OMNI_LOG_LINE_MAX);
    }
    if (g_log_lock_init) omni_mutex_unlock(&g_log_lock);
    return n;
}

void omni_log_clear(void) {
    if (g_log_lock_init) omni_mutex_lock(&g_log_lock);
    g_log_head = 0;
    g_log_count = 0;
    if (g_log_lock_init) omni_mutex_unlock(&g_log_lock);
}

int64_t omni_now_ms(void) {
#ifdef _WIN32
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    uint64_t t = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    return (int64_t)((t - 116444736000000000ULL) / 10000ULL);
#else
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (int64_t)tv.tv_sec * 1000LL + (int64_t)(tv.tv_usec / 1000);
#endif
}

int64_t omni_monotonic_ms(void) {
#ifdef _WIN32
    return (int64_t)GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000LL);
#endif
}

void omni_sleep_ms(int ms) {
    if (ms <= 0) return;
#ifdef _WIN32
    Sleep((DWORD)ms);
#else
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
#endif
}

static void epoch_to_utc_tm(int64_t epoch_ms, struct tm *out_tm) {
    time_t secs = (time_t)(epoch_ms / 1000LL);
#ifdef _WIN32
    gmtime_s(out_tm, &secs);
#else
    gmtime_r(&secs, out_tm);
#endif
}

static void epoch_to_local_tm(int64_t epoch_ms, struct tm *out_tm) {
    time_t secs = (time_t)(epoch_ms / 1000LL);
#ifdef _WIN32
    localtime_s(out_tm, &secs);
#else
    localtime_r(&secs, out_tm);
#endif
}

void omni_format_iso8601_utc(int64_t epoch_ms, char *buf, size_t buf_len) {
    struct tm t;
    epoch_to_utc_tm(epoch_ms, &t);
    snprintf(buf, buf_len, "%04d-%02d-%02dT%02d:%02d:%02dZ",
             t.tm_year + 1900, t.tm_mon + 1, t.tm_mday,
             t.tm_hour, t.tm_min, t.tm_sec);
}

void omni_format_date_ymd(int64_t epoch_ms, char *buf, size_t buf_len) {
    struct tm t;
    epoch_to_local_tm(epoch_ms, &t);
    snprintf(buf, buf_len, "%04d-%02d-%02d",
             t.tm_year + 1900, t.tm_mon + 1, t.tm_mday);
}

void omni_format_filename_ts(int64_t epoch_ms, char *buf, size_t buf_len) {
    struct tm t;
    epoch_to_local_tm(epoch_ms, &t);
    snprintf(buf, buf_len, "%04d%02d%02d_%02d%02d%02d",
             t.tm_year + 1900, t.tm_mon + 1, t.tm_mday,
             t.tm_hour, t.tm_min, t.tm_sec);
}

/* Threading */
void omni_mutex_init(omni_mutex_t *m) {
#ifdef _WIN32
    InitializeCriticalSection(m);
#else
    pthread_mutex_init(m, NULL);
#endif
}

void omni_mutex_destroy(omni_mutex_t *m) {
#ifdef _WIN32
    DeleteCriticalSection(m);
#else
    pthread_mutex_destroy(m);
#endif
}

void omni_mutex_lock(omni_mutex_t *m) {
#ifdef _WIN32
    EnterCriticalSection(m);
#else
    pthread_mutex_lock(m);
#endif
}

void omni_mutex_unlock(omni_mutex_t *m) {
#ifdef _WIN32
    LeaveCriticalSection(m);
#else
    pthread_mutex_unlock(m);
#endif
}

void omni_cond_init(omni_cond_t *c) {
#ifdef _WIN32
    InitializeConditionVariable(c);
#else
    pthread_cond_init(c, NULL);
#endif
}

void omni_cond_destroy(omni_cond_t *c) {
#ifdef _WIN32
    (void)c;
#else
    pthread_cond_destroy(c);
#endif
}

void omni_cond_wait(omni_cond_t *c, omni_mutex_t *m) {
#ifdef _WIN32
    SleepConditionVariableCS(c, m, INFINITE);
#else
    pthread_cond_wait(c, m);
#endif
}

bool omni_cond_timedwait(omni_cond_t *c, omni_mutex_t *m, int timeout_ms) {
#ifdef _WIN32
    return SleepConditionVariableCS(c, m, (DWORD)(timeout_ms > 0 ? timeout_ms : 1)) != 0;
#else
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += timeout_ms / 1000;
    ts.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec += 1;
        ts.tv_nsec -= 1000000000L;
    }
    return pthread_cond_timedwait(c, m, &ts) == 0;
#endif
}

void omni_cond_signal(omni_cond_t *c) {
#ifdef _WIN32
    WakeConditionVariable(c);
#else
    pthread_cond_signal(c);
#endif
}

void omni_cond_broadcast(omni_cond_t *c) {
#ifdef _WIN32
    WakeAllConditionVariable(c);
#else
    pthread_cond_broadcast(c);
#endif
}

void omni_socket_tune_low_latency(omni_socket_t s, int rcvbuf, int sndbuf) {
    if (s == OMNI_INVALID_SOCKET) return;
    int one = 1;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
    if (rcvbuf > 0) setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char *)&rcvbuf, sizeof(rcvbuf));
    if (sndbuf > 0) setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char *)&sndbuf, sizeof(sndbuf));
}

#ifdef _WIN32
typedef struct {
    omni_thread_fn fn;
    void *arg;
} win_thread_ctx_t;

static unsigned __stdcall win_thread_trampoline(void *p) {
    win_thread_ctx_t *ctx = (win_thread_ctx_t *)p;
    omni_thread_fn fn = ctx->fn;
    void *arg = ctx->arg;
    free(ctx);
    fn(arg);
    return 0;
}
#endif

bool omni_thread_create(omni_thread_t *t, omni_thread_fn fn, void *arg) {
#ifdef _WIN32
    win_thread_ctx_t *ctx = (win_thread_ctx_t *)malloc(sizeof(win_thread_ctx_t));
    if (!ctx) return false;
    ctx->fn = fn;
    ctx->arg = arg;
    uintptr_t h = _beginthreadex(NULL, 0, win_thread_trampoline, ctx, 0, NULL);
    if (!h) { free(ctx); return false; }
    *t = (HANDLE)h;
    return true;
#else
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    /* Compact 512 KB stack instead of 8 MB Linux default (slashes process VSZ by ~16x) */
    pthread_attr_setstacksize(&attr, 512 * 1024);
    int rc = pthread_create(t, &attr, fn, arg);
    pthread_attr_destroy(&attr);
    return rc == 0;
#endif
}

void omni_thread_join(omni_thread_t t) {
#ifdef _WIN32
    WaitForSingleObject(t, INFINITE);
    CloseHandle(t);
#else
    pthread_join(t, NULL);
#endif
}

void omni_thread_detach(omni_thread_t t) {
#ifdef _WIN32
    CloseHandle(t);
#else
    pthread_detach(t);
#endif
}

/* Sockets */
void omni_socket_close(omni_socket_t s) {
    if (s == OMNI_INVALID_SOCKET) return;
#ifdef _WIN32
    closesocket(s);
#else
    close(s);
#endif
}

bool omni_socket_set_timeout(omni_socket_t s, int recv_ms, int send_ms) {
#ifdef _WIN32
    DWORD r = (DWORD)(recv_ms > 0 ? recv_ms : 0);
    DWORD w = (DWORD)(send_ms > 0 ? send_ms : 0);
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&r, sizeof(r));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&w, sizeof(w));
#else
    struct timeval r = { recv_ms / 1000, (recv_ms % 1000) * 1000 };
    struct timeval w = { send_ms / 1000, (send_ms % 1000) * 1000 };
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &r, sizeof(r));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &w, sizeof(w));
#endif
    return true;
}

bool omni_socket_set_nonblocking(omni_socket_t s, bool nb) {
#ifdef _WIN32
    u_long mode = nb ? 1 : 0;
    return ioctlsocket(s, FIONBIO, &mode) == 0;
#else
    int flags = fcntl(s, F_GETFL, 0);
    if (flags < 0) return false;
    if (nb) flags |= O_NONBLOCK;
    else flags &= ~O_NONBLOCK;
    return fcntl(s, F_SETFL, flags) == 0;
#endif
}

omni_socket_t omni_tcp_connect_cancelable(const char *host, int port, int timeout_ms, volatile bool *keep_running) {
    if (!host || port <= 0 || port > 65535) return OMNI_INVALID_SOCKET;
    if (keep_running && !*keep_running) return OMNI_INVALID_SOCKET;
    struct addrinfo hints, *res = NULL, *rp = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", port);
    if (getaddrinfo(host, port_str, &hints, &res) != 0 || !res) {
        return OMNI_INVALID_SOCKET;
    }

    omni_socket_t sock = OMNI_INVALID_SOCKET;
    for (rp = res; rp != NULL; rp = rp->ai_next) {
        if (keep_running && !*keep_running) break;
        sock = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (sock == OMNI_INVALID_SOCKET) continue;

        omni_socket_set_nonblocking(sock, true);
        int rc = connect(sock, rp->ai_addr, (int)rp->ai_addrlen);
        if (rc == 0) {
            omni_socket_set_nonblocking(sock, false);
            break;
        }
        int rem_ms = timeout_ms > 0 ? timeout_ms : 5000;
        bool connected = false;
#ifdef _WIN32
        int err = WSAGetLastError();
        if (err != WSAEWOULDBLOCK && err != WSAEINPROGRESS) {
            omni_socket_close(sock);
            sock = OMNI_INVALID_SOCKET;
            continue;
        }
        while (rem_ms > 0 && (!keep_running || *keep_running)) {
            int step = keep_running ? (rem_ms < 100 ? rem_ms : 100) : rem_ms;
            fd_set wfds, efds;
            FD_ZERO(&wfds); FD_ZERO(&efds);
            FD_SET(sock, &wfds); FD_SET(sock, &efds);
            struct timeval tv = { step / 1000, (step % 1000) * 1000 };
            int sel = select(0, NULL, &wfds, &efds, &tv);
            if (sel > 0) {
                int so_err = 0; int len = sizeof(so_err);
                if (FD_ISSET(sock, &wfds) &&
                    getsockopt(sock, SOL_SOCKET, SO_ERROR, (char *)&so_err, &len) == 0 && so_err == 0) {
                    connected = true;
                }
                break;
            } else if (sel < 0) {
                break;
            }
            rem_ms -= step;
        }
#else
        if (errno != EINPROGRESS) {
            omni_socket_close(sock);
            sock = OMNI_INVALID_SOCKET;
            continue;
        }
        while (rem_ms > 0 && (!keep_running || *keep_running)) {
            int step = keep_running ? (rem_ms < 100 ? rem_ms : 100) : rem_ms;
            struct pollfd pfd;
            pfd.fd = sock;
            pfd.events = POLLOUT;
            int sel = poll(&pfd, 1, step);
            if (sel > 0) {
                int so_err = 0; socklen_t len = sizeof(so_err);
                if ((pfd.revents & POLLOUT) &&
                    getsockopt(sock, SOL_SOCKET, SO_ERROR, &so_err, &len) == 0 && so_err == 0) {
                    connected = true;
                }
                break;
            } else if (sel < 0 && errno != EINTR) {
                break;
            }
            rem_ms -= step;
        }
#endif
        if (connected) {
            omni_socket_set_nonblocking(sock, false);
            break;
        }
        omni_socket_close(sock);
        sock = OMNI_INVALID_SOCKET;
    }
    freeaddrinfo(res);
    if (sock != OMNI_INVALID_SOCKET) {
        omni_socket_set_timeout(sock, timeout_ms > 0 ? timeout_ms : 5000,
                                timeout_ms > 0 ? timeout_ms : 5000);
        omni_socket_tune_low_latency(sock, 524288, 0);
    }
    return sock;
}

omni_socket_t omni_tcp_connect(const char *host, int port, int timeout_ms) {
    return omni_tcp_connect_cancelable(host, port, timeout_ms, NULL);
}

omni_socket_t omni_tcp_listen(const char *bind_ip, int port, int backlog) {
    omni_socket_t s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == OMNI_INVALID_SOCKET) return OMNI_INVALID_SOCKET;
    int yes = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&yes, sizeof(yes));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (!bind_ip || bind_ip[0] == '\0' || strcmp(bind_ip, "0.0.0.0") == 0) {
        addr.sin_addr.s_addr = INADDR_ANY;
    } else {
        inet_pton(AF_INET, bind_ip, &addr.sin_addr);
    }
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        omni_socket_close(s);
        return OMNI_INVALID_SOCKET;
    }
    if (listen(s, backlog > 0 ? backlog : 32) != 0) {
        omni_socket_close(s);
        return OMNI_INVALID_SOCKET;
    }
    return s;
}

int omni_socket_send_all(omni_socket_t s, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    size_t sent = 0;
    while (sent < len) {
        int n = (int)send(s, (const char *)(p + sent), (int)(len - sent), 0);
        if (n <= 0) return -1;
        sent += (size_t)n;
    }
    return (int)sent;
}

int omni_socket_recv_line(omni_socket_t s, char *buf, size_t max_len) {
    size_t pos = 0;
    while (pos + 1 < max_len) {
        char c;
        int n = (int)recv(s, &c, 1, 0);
        if (n <= 0) {
            if (pos == 0) return -1;
            break;
        }
        if (c == '\r') continue;
        if (c == '\n') break;
        buf[pos++] = c;
    }
    buf[pos] = '\0';
    return (int)pos;
}

int omni_socket_recv_exact(omni_socket_t s, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    while (got < len) {
        int n = (int)recv(s, (char *)(p + got), (int)(len - got), 0);
        if (n <= 0) return -1;
        got += (size_t)n;
    }
    return (int)got;
}

/* Filesystem */
bool omni_mkdir_p(const char *path) {
    if (!path || !path[0]) return false;
    char tmp[1024];
    omni_strlcpy(tmp, path, sizeof(tmp));
    size_t len = strlen(tmp);
    for (size_t i = 1; i <= len; i++) {
        if (tmp[i] == '/' || tmp[i] == '\\' || tmp[i] == '\0') {
            char saved = tmp[i];
            tmp[i] = '\0';
            if (tmp[0] != '\0' && !(i == 2 && tmp[1] == ':')) {
#ifdef _WIN32
                _mkdir(tmp);
#else
                mkdir(tmp, 0755);
#endif
            }
            tmp[i] = saved;
        }
    }
    struct stat st;
    return stat(path, &st) == 0;
}

bool omni_file_exists(const char *path) {
    if (!path || !path[0]) return false;
    struct stat st;
    return stat(path, &st) == 0;
}

int64_t omni_file_size(const char *path) {
    if (!path || !path[0]) return -1;
#ifdef _WIN32
    struct __stat64 st;
    if (_stat64(path, &st) != 0) return -1;
    return (int64_t)st.st_size;
#else
    struct stat st;
    if (stat(path, &st) != 0) return -1;
    return (int64_t)st.st_size;
#endif
}

bool omni_file_delete(const char *path) {
    if (!path || !path[0]) return false;
    return remove(path) == 0;
}

bool omni_file_copy(const char *src, const char *dst) {
    FILE *in = fopen(src, "rb");
    if (!in) return false;
    FILE *out = fopen(dst, "wb");
    if (!out) { fclose(in); return false; }
    uint8_t buf[16384];
    size_t n;
    bool ok = true;
    while ((n = fread(buf, 1, sizeof(buf), in)) > 0) {
        if (fwrite(buf, 1, n, out) != n) { ok = false; break; }
    }
    fclose(in);
    fclose(out);
    return ok;
}

char *omni_file_read_all(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    if (sz < 0) { fclose(f); return NULL; }
    fseek(f, 0, SEEK_SET);
    char *buf = (char *)malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return NULL; }
    size_t n = fread(buf, 1, (size_t)sz, f);
    buf[n] = '\0';
    fclose(f);
    if (out_len) *out_len = n;
    return buf;
}

bool omni_file_write_all(const char *path, const void *data, size_t len) {
    char tmp_path[1088];
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", path);
    FILE *f = fopen(tmp_path, "wb");
    if (!f) return false;
    bool ok = (len == 0) || (fwrite(data, 1, len, f) == len);
    fclose(f);
    if (!ok) { remove(tmp_path); return false; }
#ifdef _WIN32
    remove(path);
#endif
    if (rename(tmp_path, path) != 0) {
        remove(tmp_path);
        return false;
    }
    return true;
}

void omni_get_default_home_dir(char *out, size_t cap) {
#ifdef _WIN32
    const char *hp = getenv("USERPROFILE");
    omni_strlcpy(out, (hp && hp[0]) ? hp : "C:\\", cap);
#else
    const char *hp = getenv("HOME");
    omni_strlcpy(out, (hp && hp[0]) ? hp : "/", cap);
#endif
}

void omni_get_executable_path(char *out, size_t cap) {
    out[0] = '\0';
#ifdef _WIN32
    GetModuleFileNameA(NULL, out, (DWORD)cap);
#else
    ssize_t n = readlink("/proc/self/exe", out, cap - 1);
    if (n > 0) out[n] = '\0';
    else omni_strlcpy(out, "./omnirtsp", cap);
#endif
}

bool omni_autostart_is_enabled(void) {
#ifdef _WIN32
    HKEY key;
    if (RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                      0, KEY_READ, &key) != ERROR_SUCCESS) return false;
    DWORD type = 0, sz = 0;
    bool exists = (RegQueryValueExA(key, "OmniViewRTSP", NULL, &type, NULL, &sz) == ERROR_SUCCESS);
    RegCloseKey(key);
    return exists;
#elif defined(__ANDROID__)
    char home[512], p[600];
    omni_get_default_home_dir(home, sizeof(home));
    snprintf(p, sizeof(p), "%s/.termux/boot/start-omniview.sh", home);
    return omni_file_exists(p);
#else
    char home[512], p[600];
    omni_get_default_home_dir(home, sizeof(home));
    snprintf(p, sizeof(p), "%s/.config/autostart/omniview-rtsp.desktop", home);
    return omni_file_exists(p);
#endif
}

bool omni_autostart_set(bool enable, const char *data_dir, int port) {
    char exe[600];
    omni_get_executable_path(exe, sizeof(exe));
    int p = port > 0 ? port : 8088;
    const char *dd = (data_dir && data_dir[0]) ? data_dir : "./omniview_data";

#ifdef _WIN32
    HKEY key;
    if (RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                      0, KEY_SET_VALUE, &key) != ERROR_SUCCESS) return false;
    bool ok = false;
    if (enable) {
        char cmd[1200];
        snprintf(cmd, sizeof(cmd), "\"%s\" --data-dir \"%s\" --port %d --no-browser", exe, dd, p);
        ok = (RegSetValueExA(key, "OmniViewRTSP", 0, REG_SZ,
                             (const BYTE *)cmd, (DWORD)(strlen(cmd) + 1)) == ERROR_SUCCESS);
    } else {
        LSTATUS rc = RegDeleteValueA(key, "OmniViewRTSP");
        ok = (rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND);
    }
    RegCloseKey(key);
    return ok;
#elif defined(__ANDROID__)
    char home[512], dir[580], path[640];
    omni_get_default_home_dir(home, sizeof(home));
    snprintf(dir, sizeof(dir), "%s/.termux/boot", home);
    snprintf(path, sizeof(path), "%s/start-omniview.sh", dir);
    if (!enable) return !omni_file_exists(path) || omni_file_delete(path);
    omni_mkdir_p(dir);
    char script[1400];
    snprintf(script, sizeof(script),
             "#!/data/data/com.termux/files/usr/bin/sh\n"
             "termux-wake-lock 2>/dev/null || true\n"
             "nohup \"%s\" --data-dir \"%s\" --port %d >/dev/null 2>&1 &\n",
             exe, dd, p);
    bool ok = omni_file_write_all(path, script, strlen(script));
    if (ok) chmod(path, 0755);
    return ok;
#else
    char home[512], dir[580], path[640];
    omni_get_default_home_dir(home, sizeof(home));
    snprintf(dir, sizeof(dir), "%s/.config/autostart", home);
    snprintf(path, sizeof(path), "%s/omniview-rtsp.desktop", dir);
    if (!enable) return !omni_file_exists(path) || omni_file_delete(path);
    omni_mkdir_p(dir);
    char desktop[1400];
    snprintf(desktop, sizeof(desktop),
             "[Desktop Entry]\nType=Application\nName=OmniView RTSP NVR\n"
             "Exec=\"%s\" --data-dir \"%s\" --port %d\nX-GNOME-Autostart-enabled=true\n",
             exe, dd, p);
    return omni_file_write_all(path, desktop, strlen(desktop));
#endif
}

int omni_list_subdirs(const char *dir_path, char out_names[][256], int max_count) {
    int count = 0;
#ifdef _WIN32
    if (!dir_path || !dir_path[0]) {
        DWORD mask = GetLogicalDrives();
        for (int i = 0; i < 26 && count < max_count; i++) {
            if (mask & (1U << i)) {
                snprintf(out_names[count++], 256, "%c:\\", 'A' + i);
            }
        }
        return count;
    }
    char pattern[600];
    size_t dl = strlen(dir_path);
    snprintf(pattern, sizeof(pattern), "%s%s*", dir_path,
             (dl > 0 && (dir_path[dl-1] == '\\' || dir_path[dl-1] == '/')) ? "" : "\\");
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
            strcmp(fd.cFileName, ".") != 0 && strcmp(fd.cFileName, "..") != 0) {
            omni_strlcpy(out_names[count++], fd.cFileName, 256);
        }
    } while (count < max_count && FindNextFileA(h, &fd));
    FindClose(h);
#else
    const char *p = (dir_path && dir_path[0]) ? dir_path : "/";
    DIR *d = opendir(p);
    if (!d) return 0;
    struct dirent *ent;
    while (count < max_count && (ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
        char full[768];
        snprintf(full, sizeof(full), "%s/%s", p, ent->d_name);
        struct stat st;
        if (stat(full, &st) == 0 && S_ISDIR(st.st_mode)) {
            omni_strlcpy(out_names[count++], ent->d_name, 256);
        }
    }
    closedir(d);
#endif
    return count;
}

EndpointKind omni_classify_ip(const char *if_name, const char *ip_str) {
    if (!ip_str) return ENDPOINT_OTHER;
    unsigned int a = 0, b = 0, c = 0, d = 0;
    if (sscanf(ip_str, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) return ENDPOINT_OTHER;
    if (a == 100 && b >= 64 && b <= 127) return ENDPOINT_TAILSCALE;
    if (if_name) {
        if (omni_strcasestr(if_name, "tailscale")) return ENDPOINT_TAILSCALE;
        if (omni_strcasestr(if_name, "wg") || omni_strcasestr(if_name, "wireguard")) return ENDPOINT_WIREGUARD;
        if (omni_strcasestr(if_name, "zt") || omni_strcasestr(if_name, "zerotier")) return ENDPOINT_ZEROTIER;
        if (omni_strcasestr(if_name, "tun") || omni_strcasestr(if_name, "tap") || omni_strcasestr(if_name, "vpn")) return ENDPOINT_VPN_TUNNEL;
        if (omni_strcasestr(if_name, "rndis") || omni_strcasestr(if_name, "usb") || omni_strcasestr(if_name, "ap")) return ENDPOINT_HOTSPOT_USB;
    }
    if (a == 192 && b == 168 && (c == 43 || c == 42 || c == 137)) return ENDPOINT_HOTSPOT_USB;
    if (a == 192 && b == 168) return ENDPOINT_WIFI_LAN;
    if (a == 10) return ENDPOINT_WIFI_LAN;
    if (a == 172 && b >= 16 && b <= 31) return ENDPOINT_WIFI_LAN;
    return ENDPOINT_OTHER;
}

int omni_enumerate_endpoints(int hub_port, const char *external_url,
                             NetworkEndpoint *out_list, int max_count) {
    int count = 0;
    if (external_url && external_url[0] && count < max_count) {
        NetworkEndpoint *ep = &out_list[count++];
        omni_strlcpy(ep->interface_name, "external", sizeof(ep->interface_name));
        omni_strlcpy(ep->ip_address, external_url, sizeof(ep->ip_address));
        ep->kind = ENDPOINT_EXTERNAL_TUNNEL;
        omni_strlcpy(ep->url, external_url, sizeof(ep->url));
    }
#ifdef _WIN32
    ULONG sz = 16384;
    PIP_ADAPTER_ADDRESSES addrs = (PIP_ADAPTER_ADDRESSES)malloc(sz);
    if (addrs && GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
                                      NULL, addrs, &sz) == NO_ERROR) {
        for (PIP_ADAPTER_ADDRESSES a = addrs; a && count < max_count; a = a->Next) {
            if (a->OperStatus != IfOperStatusUp) continue;
            for (PIP_ADAPTER_UNICAST_ADDRESS ua = a->FirstUnicastAddress; ua && count < max_count; ua = ua->Next) {
                if (ua->Address.lpSockaddr->sa_family != AF_INET) continue;
                struct sockaddr_in *sin = (struct sockaddr_in *)ua->Address.lpSockaddr;
                char ip[64];
                inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip));
                if (strcmp(ip, "127.0.0.1") == 0 || strncmp(ip, "169.254.", 8) == 0) continue;
                NetworkEndpoint *ep = &out_list[count++];
                wcstombs(ep->interface_name, a->FriendlyName, sizeof(ep->interface_name) - 1);
                ep->interface_name[sizeof(ep->interface_name) - 1] = '\0';
                omni_strlcpy(ep->ip_address, ip, sizeof(ep->ip_address));
                ep->kind = omni_classify_ip(ep->interface_name, ip);
                snprintf(ep->url, sizeof(ep->url), "http://%s:%d", ip, hub_port);
            }
        }
    }
    free(addrs);
#else
    struct ifaddrs *ifaddr = NULL;
    if (getifaddrs(&ifaddr) == 0 && ifaddr) {
        for (struct ifaddrs *ifa = ifaddr; ifa && count < max_count; ifa = ifa->ifa_next) {
            if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) continue;
            if (!(ifa->ifa_flags & IFF_UP)) continue;
            struct sockaddr_in *sin = (struct sockaddr_in *)ifa->ifa_addr;
            char ip[64];
            inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip));
            if (strcmp(ip, "127.0.0.1") == 0 || strncmp(ip, "169.254.", 8) == 0) continue;
            NetworkEndpoint *ep = &out_list[count++];
            omni_strlcpy(ep->interface_name, ifa->ifa_name ? ifa->ifa_name : "eth", sizeof(ep->interface_name));
            omni_strlcpy(ep->ip_address, ip, sizeof(ep->ip_address));
            ep->kind = omni_classify_ip(ep->interface_name, ip);
            snprintf(ep->url, sizeof(ep->url), "http://%s:%d", ip, hub_port);
        }
        freeifaddrs(ifaddr);
    }
#endif
    if (count == 0 && count < max_count) {
        NetworkEndpoint *ep = &out_list[count++];
        omni_strlcpy(ep->interface_name, "lo", sizeof(ep->interface_name));
        omni_strlcpy(ep->ip_address, "127.0.0.1", sizeof(ep->ip_address));
        ep->kind = ENDPOINT_WIFI_LAN;
        snprintf(ep->url, sizeof(ep->url), "http://127.0.0.1:%d", hub_port);
    }
    return count;
}

void omni_get_system_health(const char *storage_path, int64_t start_time_ms,
                            HubSystemHealth *out) {
    memset(out, 0, sizeof(*out));
    omni_strlcpy(out->device_name, "OmniView-C Hub", sizeof(out->device_name));
    out->battery_percent = 100;
    out->is_plugged_in = true;
    out->battery_temp_c = 30.0f;
    out->uptime_seconds = (omni_now_ms() - start_time_ms) / 1000LL;
    omni_strlcpy(out->thermal_status, "NORMAL", sizeof(out->thermal_status));

    const char *path = (storage_path && storage_path[0]) ? storage_path : ".";
#ifdef _WIN32
    char comp[128];
    DWORD clen = sizeof(comp);
    if (GetComputerNameA(comp, &clen)) {
        snprintf(out->device_name, sizeof(out->device_name), "OmniView (%s)", comp);
    }
    ULARGE_INTEGER avail, total, free_b;
    if (GetDiskFreeSpaceExA(path, &avail, &total, &free_b)) {
        out->free_storage_mb = (int64_t)(avail.QuadPart / (1024ULL * 1024ULL));
        out->total_storage_mb = (int64_t)(total.QuadPart / (1024ULL * 1024ULL));
    }
    SYSTEM_POWER_STATUS pwr;
    if (GetSystemPowerStatus(&pwr)) {
        if (pwr.BatteryLifePercent <= 100) out->battery_percent = pwr.BatteryLifePercent;
        out->is_plugged_in = (pwr.ACLineStatus == 1);
    }
    MEMORYSTATUSEX mem;
    mem.dwLength = sizeof(mem);
    if (GlobalMemoryStatusEx(&mem)) {
        out->ram_used_percent = (int)mem.dwMemoryLoad;
    }
#else
    char host[64] = {0};
    if (gethostname(host, sizeof(host) - 1) == 0 && host[0]) {
        snprintf(out->device_name, sizeof(out->device_name), "OmniView (%s)", host);
    }
    struct statvfs vfs;
    if (statvfs(path, &vfs) == 0) {
        out->free_storage_mb = (int64_t)(((uint64_t)vfs.f_bavail * vfs.f_frsize) / (1024ULL * 1024ULL));
        out->total_storage_mb = (int64_t)(((uint64_t)vfs.f_blocks * vfs.f_frsize) / (1024ULL * 1024ULL));
    }
    FILE *mf = fopen("/proc/meminfo", "r");
    if (mf) {
        long total_kb = 0, avail_kb = 0;
        char line[128];
        while (fgets(line, sizeof(line), mf)) {
            if (strncmp(line, "MemTotal:", 9) == 0) sscanf(line + 9, "%ld", &total_kb);
            else if (strncmp(line, "MemAvailable:", 13) == 0) sscanf(line + 13, "%ld", &avail_kb);
        }
        fclose(mf);
        if (total_kb > 0) {
            out->ram_used_percent = (int)(((total_kb - avail_kb) * 100L) / total_kb);
        }
    }
    FILE *bf = fopen("/sys/class/power_supply/battery/capacity", "r");
    if (bf) { fscanf(bf, "%d", &out->battery_percent); fclose(bf); }
    FILE *tf = fopen("/sys/class/power_supply/battery/temp", "r");
    if (tf) {
        int tenth_c = 300;
        if (fscanf(tf, "%d", &tenth_c) == 1) out->battery_temp_c = tenth_c / 10.0f;
        fclose(tf);
    }
#endif
    if (out->battery_temp_c >= 48.0f) omni_strlcpy(out->thermal_status, "CRITICAL", sizeof(out->thermal_status));
    else if (out->battery_temp_c >= 44.0f) omni_strlcpy(out->thermal_status, "HOT", sizeof(out->thermal_status));
    else if (out->battery_temp_c >= 40.0f) omni_strlcpy(out->thermal_status, "WARM", sizeof(out->thermal_status));
}

bool omni_is_command_available(const char *cmd) {
    char check[256];
#ifdef _WIN32
    snprintf(check, sizeof(check), "where %s >NUL 2>&1", cmd);
#else
    snprintf(check, sizeof(check), "command -v %s >/dev/null 2>&1", cmd);
#endif
    return system(check) == 0;
}

int omni_run_capture(const char *cmd, uint8_t **out_buf, size_t *out_len, size_t max_bytes) {
    if (!cmd || !out_buf || !out_len) return -1;
    *out_buf = NULL;
    *out_len = 0;
#ifdef _WIN32
    FILE *fp = _popen(cmd, "rb");
#else
    FILE *fp = popen(cmd, "r");
#endif
    if (!fp) return -1;
    size_t cap = 65536;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf) {
#ifdef _WIN32
        _pclose(fp);
#else
        pclose(fp);
#endif
        return -1;
    }
    size_t total = 0;
    uint8_t chunk[8192];
    size_t n;
    while ((n = fread(chunk, 1, sizeof(chunk), fp)) > 0) {
        if (max_bytes > 0 && total + n > max_bytes) {
            n = max_bytes - total;
        }
        if (total + n > cap) {
            cap = (total + n) * 2;
            uint8_t *nb = (uint8_t *)realloc(buf, cap);
            if (!nb) { free(buf); buf = NULL; break; }
            buf = nb;
        }
        memcpy(buf + total, chunk, n);
        total += n;
        if (max_bytes > 0 && total >= max_bytes) break;
    }
#ifdef _WIN32
    int rc = _pclose(fp);
#else
    int rc = pclose(fp);
#endif
    if (!buf) return -1;
    *out_buf = buf;
    *out_len = total;
    return rc;
}

int omni_strcasecmp(const char *a, const char *b) {
    if (!a && !b) return 0;
    if (!a) return -1;
    if (!b) return 1;
    while (*a && *b) {
        int d = tolower((unsigned char)*a) - tolower((unsigned char)*b);
        if (d != 0) return d;
        a++; b++;
    }
    return tolower((unsigned char)*a) - tolower((unsigned char)*b);
}

int omni_strncasecmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        int ca = tolower((unsigned char)a[i]);
        int cb = tolower((unsigned char)b[i]);
        if (ca != cb || ca == 0) return ca - cb;
    }
    return 0;
}

const char *omni_strcasestr(const char *haystack, const char *needle) {
    if (!haystack || !needle) return NULL;
    size_t nlen = strlen(needle);
    if (nlen == 0) return haystack;
    for (; *haystack; haystack++) {
        if (omni_strncasecmp(haystack, needle, nlen) == 0) return haystack;
    }
    return NULL;
}

void omni_strlcpy(char *dst, const char *src, size_t dst_size) {
    if (!dst || dst_size == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t len = strlen(src);
    if (len >= dst_size) len = dst_size - 1;
    memcpy(dst, src, len);
    dst[len] = '\0';
}
