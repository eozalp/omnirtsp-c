#ifndef OMNI_STORAGE_SYNC_H
#define OMNI_STORAGE_SYNC_H

#include "omnirtsp.h"
#include "db.h"

#define STORAGE_QUEUE_MAX 128

typedef struct {
    OmniDatabase *db;
    omni_mutex_t lock;
    omni_cond_t cond;
    omni_thread_t worker;
    volatile bool running;
    bool started;
    char clip_ids[STORAGE_QUEUE_MAX][64];
    int head;
    int tail;
    int count;
} StorageUploadQueue;

void storage_build_remote_path(const CloudConfigEntity *cfg, const RecordedClipEntity *clip,
                               char *out, size_t out_cap);

void storage_s3_sign_v4(const char *access_key, const char *secret_key,
                        const char *region, const char *method,
                        const char *canonical_uri, const char *host,
                        const char *amz_date, const char *date_stamp,
                        const char *payload_sha256,
                        char *out_auth, size_t auth_cap);

StorageConnectionTestResult storage_test_connection(const CloudConfigEntity *cfg);

bool storage_upload_clip(OmniDatabase *db, const CloudConfigEntity *cfg,
                         RecordedClipEntity *clip, char *out_err, size_t err_cap);

/* Async background upload queue with retry/backoff */
void storage_queue_init(StorageUploadQueue *q, OmniDatabase *db);
void storage_queue_destroy(StorageUploadQueue *q);
bool storage_queue_enqueue(StorageUploadQueue *q, const char *clip_id);

/* Full /24 parallel LAN storage discovery */
int storage_discover_lan_endpoints(DiscoveredStorageEndpoint *out_list, int max_count);

#endif /* OMNI_STORAGE_SYNC_H */
