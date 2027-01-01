#ifndef OMNI_PLATFORM_H
#define OMNI_PLATFORM_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "omnirtsp.h"

#ifdef _WIN32
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #include <windows.h>
  typedef SOCKET omni_socket_t;
  #define OMNI_INVALID_SOCKET INVALID_SOCKET
  typedef HANDLE omni_thread_t;
  typedef CRITICAL_SECTION omni_mutex_t;
  typedef CONDITION_VARIABLE omni_cond_t;
  #define OMNI_PATH_SEP '\\'
#else
  #include <sys/types.h>
  #include <sys/socket.h>
  #include <netinet/in.h>
  #include <arpa/inet.h>
  #include <netdb.h>
  #include <unistd.h>
  #include <pthread.h>
  typedef int omni_socket_t;
  #define OMNI_INVALID_SOCKET (-1)
  typedef pthread_t omni_thread_t;
  typedef pthread_mutex_t omni_mutex_t;
  typedef pthread_cond_t omni_cond_t;
  #define OMNI_PATH_SEP '/'
#endif

typedef void *(*omni_thread_fn)(void *arg);

/* Lifecycle */
bool omni_platform_init(void);
void omni_platform_cleanup(void);

/* Time */
int64_t omni_now_ms(void);
int64_t omni_monotonic_ms(void);
void omni_sleep_ms(int ms);
void omni_format_iso8601_utc(int64_t epoch_ms, char *buf, size_t buf_len);
void omni_format_date_ymd(int64_t epoch_ms, char *buf, size_t buf_len);
void omni_format_filename_ts(int64_t epoch_ms, char *buf, size_t buf_len);

/* Threading & Mutex */
void omni_mutex_init(omni_mutex_t *m);
void omni_mutex_destroy(omni_mutex_t *m);
void omni_mutex_lock(omni_mutex_t *m);
void omni_mutex_unlock(omni_mutex_t *m);
void omni_cond_init(omni_cond_t *c);
void omni_cond_destroy(omni_cond_t *c);
void omni_cond_wait(omni_cond_t *c, omni_mutex_t *m);
bool omni_cond_timedwait(omni_cond_t *c, omni_mutex_t *m, int timeout_ms);
void omni_cond_signal(omni_cond_t *c);
void omni_cond_broadcast(omni_cond_t *c);
bool omni_thread_create(omni_thread_t *t, omni_thread_fn fn, void *arg);
void omni_thread_join(omni_thread_t t);
void omni_thread_detach(omni_thread_t t);

/* Sockets */
void omni_socket_close(omni_socket_t s);
bool omni_socket_set_timeout(omni_socket_t s, int recv_ms, int send_ms);
bool omni_socket_set_nonblocking(omni_socket_t s, bool nb);
void omni_socket_tune_low_latency(omni_socket_t s, int rcvbuf, int sndbuf);
omni_socket_t omni_tcp_connect(const char *host, int port, int timeout_ms);
omni_socket_t omni_tcp_connect_cancelable(const char *host, int port, int timeout_ms, volatile bool *keep_running);
omni_socket_t omni_tcp_listen(const char *bind_ip, int port, int backlog);
int omni_socket_send_all(omni_socket_t s, const void *data, size_t len);
int omni_socket_recv_line(omni_socket_t s, char *buf, size_t max_len);
int omni_socket_recv_exact(omni_socket_t s, void *buf, size_t len);

/* Filesystem */
bool omni_mkdir_p(const char *path);
bool omni_file_exists(const char *path);
int64_t omni_file_size(const char *path);
bool omni_file_delete(const char *path);
bool omni_file_copy(const char *src, const char *dst);
char *omni_file_read_all(const char *path, size_t *out_len);
bool omni_file_write_all(const char *path, const void *data, size_t len);
int omni_list_subdirs(const char *dir_path, char out_names[][256], int max_count);
void omni_get_default_home_dir(char *out, size_t cap);
void omni_get_executable_path(char *out, size_t cap);
bool omni_autostart_is_enabled(void);
bool omni_autostart_set(bool enable, const char *data_dir, int port);

/* System Telemetry & Network Interfaces */
int omni_enumerate_endpoints(int hub_port, const char *external_url,
                             NetworkEndpoint *out_list, int max_count);
EndpointKind omni_classify_ip(const char *if_name, const char *ip_str);
void omni_get_system_health(const char *storage_path, int64_t start_time_ms,
                            HubSystemHealth *out_health);
bool omni_is_command_available(const char *cmd);
int omni_run_capture(const char *cmd, uint8_t **out_buf, size_t *out_len, size_t max_bytes);

/* Portable string helpers */
int omni_strcasecmp(const char *a, const char *b);
int omni_strncasecmp(const char *a, const char *b, size_t n);
const char *omni_strcasestr(const char *haystack, const char *needle);
void omni_strlcpy(char *dst, const char *src, size_t dst_size);

/* In-memory ring-buffer Console Log (embedded in Web UI Settings; zero console window needed!) */
#define OMNI_LOG_RING_CAP 160
#define OMNI_LOG_LINE_MAX 224
void omni_log(const char *tag, const char *fmt, ...);
int  omni_log_get_lines(char out_lines[][OMNI_LOG_LINE_MAX], int max_lines);
void omni_log_clear(void);

#endif /* OMNI_PLATFORM_H */
