#ifndef OMNI_HUB_SERVER_H
#define OMNI_HUB_SERVER_H

#include "omnirtsp.h"
#include "db.h"
#include "rtsp_client.h"
#include "recorder.h"
#include "motion.h"
#include "camera_node.h"
#include "storage_sync.h"
#include "desktop_dock.h"

#ifdef OMNI_HAVE_OPENSSL
#include <openssl/ssl.h>
#include <openssl/err.h>
#endif

#define HUB_MAX_SESSIONS 64
#define HUB_MAX_RATELIMIT 64
#define HUB_POOL_WORKERS 12
#define HUB_POOL_QUEUE_CAP 128

typedef struct {
    char token[65];
    int64_t expires_ms;
} HubSession;

typedef struct {
    char ip[64];
    int fails;
    int64_t locked_until_ms;
} HubRateLimit;

typedef struct {
    int64_t start;
    int64_t end;
    int64_t total;
    bool valid;
} HttpByteRange;

typedef struct {
    omni_socket_t sock;
    char client_ip[64];
} HubQueuedJob;

typedef struct {
    OmniDatabase *db;
    RtspStreamManager *rtsp;
    RecordingManager *recorder;
    MotionEngine *motion;
    CameraNodeServer *node;
    StorageUploadQueue *upload_queue;
    DesktopDock *dock;

    omni_mutex_t lock;
    omni_cond_t q_cond;
    omni_socket_t listen_sock;
    omni_thread_t accept_thread;
    omni_thread_t pool_threads[HUB_POOL_WORKERS];
    int pool_started;

    HubQueuedJob job_queue[HUB_POOL_QUEUE_CAP];
    int q_head;
    int q_tail;
    int q_count;

#ifdef OMNI_HAVE_OPENSSL
    SSL_CTX *ssl_ctx;
#endif
    bool tls_enabled;

    volatile bool running;
    volatile bool shutdown_requested;
    bool started;
    int active_connections;
    int64_t started_at_ms;

    HubSession sessions[HUB_MAX_SESSIONS];
    HubRateLimit ratelimits[HUB_MAX_RATELIMIT];

    /* Cached network endpoints (refreshed every 30s instead of every 5s poll) */
    NetworkEndpoint cached_eps[OMNI_MAX_ENDPOINTS];
    int cached_eps_count;
    int64_t cached_eps_at_ms;
} RemoteHubServer;

bool hub_parse_byte_range(const char *range_header, int64_t total_len, HttpByteRange *out);
bool hub_ip_allowed_for_scope(const char *client_ip, HubAccessScope scope);

void hub_server_init(RemoteHubServer *srv, OmniDatabase *db, RtspStreamManager *rtsp,
                     RecordingManager *recorder, MotionEngine *motion,
                     CameraNodeServer *node, StorageUploadQueue *upload_queue);
bool hub_server_enable_tls(RemoteHubServer *srv, const char *cert_file, const char *key_file);
void hub_server_destroy(RemoteHubServer *srv);
bool hub_server_start(RemoteHubServer *srv);
void hub_server_stop(RemoteHubServer *srv);

#endif /* OMNI_HUB_SERVER_H */
