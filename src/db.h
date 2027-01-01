#ifndef OMNI_DB_H
#define OMNI_DB_H

#include "omnirtsp.h"
#include "platform.h"

#ifdef OMNI_HAVE_SQLITE3
#include <sqlite3.h>
#endif

typedef struct {
    char data_dir[512];
    char db_file[600];
    char sqlite_file[600];
    char recordings_dir[600];
    char snapshots_dir[600];
    omni_mutex_t lock;

#ifdef OMNI_HAVE_SQLITE3
    sqlite3 *sql;
#endif

    /* In-memory cache / fallback when built without SQLite3 */
    CameraEntity cameras[OMNI_MAX_CAMERAS];
    int camera_count;

    RecordedClipEntity clips[OMNI_MAX_CLIPS];
    int clip_count;

    MotionAlertEntity alerts[OMNI_MAX_ALERTS];
    int alert_count;

    RecordingScheduleEntity schedules[OMNI_MAX_SCHEDULES];
    int schedule_count;

    CloudConfigEntity cloud;
    RemoteHubConfig hub;
    CameraNodeConfig node;
    DesktopDockConfig dock;
    char persisted_recs[2048];
} OmniDatabase;

bool db_init(OmniDatabase *db, const char *data_dir);
void db_destroy(OmniDatabase *db);
bool db_save(OmniDatabase *db);
bool db_load(OmniDatabase *db);
bool db_using_sqlite(const OmniDatabase *db);

/* Cameras */
int db_get_cameras(OmniDatabase *db, CameraEntity *out, int max_count);
bool db_get_camera(OmniDatabase *db, const char *id, CameraEntity *out);
bool db_upsert_camera(OmniDatabase *db, const CameraEntity *cam);
bool db_delete_camera(OmniDatabase *db, const char *id);

/* Clips */
int db_get_clips(OmniDatabase *db, const char *camera_id_filter,
                 RecordedClipEntity *out, int max_count);
bool db_get_clip(OmniDatabase *db, const char *id, RecordedClipEntity *out);
bool db_upsert_clip(OmniDatabase *db, const RecordedClipEntity *clip);
bool db_delete_clip(OmniDatabase *db, const char *id);

/* Alerts */
int db_get_alerts(OmniDatabase *db, int limit, MotionAlertEntity *out, int max_count);
bool db_add_alert(OmniDatabase *db, const MotionAlertEntity *alert);
bool db_mark_alert_read(OmniDatabase *db, const char *id);
void db_mark_all_alerts_read(OmniDatabase *db);
void db_clear_alerts(OmniDatabase *db);

/* Schedules */
int db_get_schedules(OmniDatabase *db, RecordingScheduleEntity *out, int max_count);
bool db_upsert_schedule(OmniDatabase *db, const RecordingScheduleEntity *sched);
bool db_delete_schedule(OmniDatabase *db, const char *id);

/* Configs */
void db_get_cloud_config(OmniDatabase *db, CloudConfigEntity *out);
bool db_set_cloud_config(OmniDatabase *db, const CloudConfigEntity *cfg);
void db_get_hub_config(OmniDatabase *db, RemoteHubConfig *out);
bool db_set_hub_config(OmniDatabase *db, const RemoteHubConfig *cfg);
void db_get_node_config(OmniDatabase *db, CameraNodeConfig *out);
bool db_set_node_config(OmniDatabase *db, const CameraNodeConfig *cfg);
void db_get_dock_config(OmniDatabase *db, DesktopDockConfig *out);
bool db_set_dock_config(OmniDatabase *db, const DesktopDockConfig *cfg);

/* Persisted manual recording camera IDs (auto-resume after reboot/crash) */
void db_get_persisted_recordings(OmniDatabase *db, char *out_csv, size_t cap);
void db_set_persisted_recording(OmniDatabase *db, const char *camera_id, bool active);

/* Helpers for Hub credentials */
void db_set_hub_password(RemoteHubConfig *hub, const char *plain_password);
bool db_verify_hub_password(const RemoteHubConfig *hub, const char *plain_password);

#endif /* OMNI_DB_H */
