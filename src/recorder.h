#ifndef OMNI_RECORDER_H
#define OMNI_RECORDER_H

#include "omnirtsp.h"
#include "db.h"
#include "mp4_muxer.h"
#include "rtsp_client.h"

typedef void (*clip_finalized_cb)(const RecordedClipEntity *clip, void *ud);

typedef struct {
    bool active;
    omni_mutex_t lock; /* Per-camera muxer lock: disk flush NEVER blocks other cameras! */
    char camera_id[64];
    char camera_name[128];
    char clip_id[64];
    char file_path[512];
    ClipTriggerType trigger_type;
    int motion_score;
    int64_t started_at_ms;
    int64_t expires_at_ms; /* >0 for motion post-roll */
    OmniMp4Muxer muxer;
} ActiveRecording;

typedef struct {
    OmniDatabase *db;
    RtspStreamManager *rtsp;
    omni_mutex_t lock;
    omni_cond_t sched_cond;
    ActiveRecording slots[OMNI_MAX_CAMERAS];
    volatile int active_count;
    omni_thread_t sched_thread;
    volatile bool running;
    bool sched_started;
    clip_finalized_cb on_clip_finalized;
    void *on_clip_ud;
} RecordingManager;

void recorder_init(RecordingManager *rm, OmniDatabase *db, RtspStreamManager *rtsp);
void recorder_destroy(RecordingManager *rm);
void recorder_set_clip_callback(RecordingManager *rm, clip_finalized_cb cb, void *ud);

bool recorder_start(RecordingManager *rm, const char *camera_id,
                    ClipTriggerType trigger, int motion_score);
bool recorder_stop(RecordingManager *rm, const char *camera_id);
bool recorder_is_recording(RecordingManager *rm, const char *camera_id);
int recorder_active_count(RecordingManager *rm);

/* Feed incoming H.264 NALU from RTSP stream into active recorder (if any) */
void recorder_on_nalu(RecordingManager *rm, const char *camera_id,
                      const uint8_t *nalu, size_t len, int64_t pts_ms);

/* Start/stop background weekly scheduler + chunk rotator */
void recorder_start_scheduler(RecordingManager *rm);
void recorder_stop_all(RecordingManager *rm);

/* Pure helper (testable): check if schedule is active at given local weekday (0=Sun..6=Sat) and hour/min */
bool schedule_matches_time(const RecordingScheduleEntity *s, int wday, int hour, int minute);

#endif /* OMNI_RECORDER_H */
