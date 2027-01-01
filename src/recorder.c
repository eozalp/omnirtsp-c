#include "recorder.h"
#include "crypto.h"
#include "timeline.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static const char *DAY_NAMES[7] = { "SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT" };

bool schedule_matches_time(const RecordingScheduleEntity *s, int wday, int hour, int minute) {
    if (!s || !s->is_enabled || wday < 0 || wday > 6) return false;
    if (!omni_strcasestr(s->days_of_week, DAY_NAMES[wday])) return false;
    int now_m = hour * 60 + minute;
    int start_m = s->start_hour * 60 + s->start_minute;
    int end_m = s->end_hour * 60 + s->end_minute;
    if (start_m == end_m) return true;
    if (start_m < end_m) {
        return now_m >= start_m && now_m < end_m;
    } else {
        /* Overnight wrap (e.g. 22:00 -> 06:00) */
        return now_m >= start_m || now_m < end_m;
    }
}

static ActiveRecording *find_slot_locked(RecordingManager *rm, const char *cam_id) {
    for (int i = 0; i < OMNI_MAX_CAMERAS; i++) {
        if (rm->slots[i].active && strcmp(rm->slots[i].camera_id, cam_id) == 0) {
            return &rm->slots[i];
        }
    }
    return NULL;
}

static ActiveRecording *alloc_slot_locked(RecordingManager *rm) {
    for (int i = 0; i < OMNI_MAX_CAMERAS; i++) {
        if (!rm->slots[i].active) return &rm->slots[i];
    }
    return NULL;
}

static bool start_slot_locked(RecordingManager *rm, const CameraEntity *cam,
                              ClipTriggerType trigger, int motion_score) {
    ActiveRecording *existing = find_slot_locked(rm, cam->id);
    if (existing) {
        if (trigger == CLIP_TRIGGER_MOTION_ALERT) {
            existing->expires_at_ms = omni_now_ms() + 30000LL;
            if (motion_score > existing->motion_score) existing->motion_score = motion_score;
        }
        return true;
    }
    ActiveRecording *slot = alloc_slot_locked(rm);
    if (!slot) return false;

    omni_mutex_lock(&slot->lock);
    omni_uuid_v4(slot->clip_id);
    omni_strlcpy(slot->camera_id, cam->id, sizeof(slot->camera_id));
    omni_strlcpy(slot->camera_name, cam->name, sizeof(slot->camera_name));
    slot->trigger_type = trigger;
    slot->motion_score = motion_score;
    slot->started_at_ms = omni_now_ms();
    slot->expires_at_ms = (trigger == CLIP_TRIGGER_MOTION_ALERT) ? (slot->started_at_ms + 30000LL) : 0;

    char ts[32];
    omni_format_filename_ts(slot->started_at_ms, ts, sizeof(ts));
    snprintf(slot->file_path, sizeof(slot->file_path),
             "%s%cclip_%s_%s.mp4", rm->db->recordings_dir, OMNI_PATH_SEP, cam->id, ts);

    if (!mp4_muxer_open(&slot->muxer, slot->file_path, 1280, 720)) {
        omni_mutex_unlock(&slot->lock);
        return false;
    }

    if (rm->rtsp) {
        bool is_hevc = false;
        uint8_t vps[256], sps[256], pps[256];
        size_t vlen = sizeof(vps), slen = sizeof(sps), plen = sizeof(pps);
        if (rtsp_manager_get_hevc_info(rm->rtsp, cam->id, &is_hevc, vps, &vlen) && is_hevc) {
            mp4_muxer_set_hevc(&slot->muxer, true, vlen ? vps : NULL, vlen);
        }
        if (rtsp_manager_get_sps_pps(rm->rtsp, cam->id, sps, &slen, pps, &plen)) {
            mp4_muxer_set_sps_pps(&slot->muxer, slen ? sps : NULL, slen, plen ? pps : NULL, plen);
        }
        rtsp_manager_set_recording_flag(rm->rtsp, cam->id, true);
    }

    slot->active = true;
    rm->active_count++;
    omni_mutex_unlock(&slot->lock);
    return true;
}

static void export_clip_to_custom_folder(OmniDatabase *db, RecordedClipEntity *clip) {
    if (!db || !clip || !clip->file_path[0]) return;
    CloudConfigEntity cc;
    db_get_cloud_config(db, &cc);
    if (cc.auto_save_to_device_folder && cc.custom_folder_path[0]) {
        omni_mkdir_p(cc.custom_folder_path);
        const char *base = strrchr(clip->file_path, OMNI_PATH_SEP);
        base = base ? (base + 1) : clip->file_path;
        snprintf(clip->local_export_uri, sizeof(clip->local_export_uri),
                 "%s%c%s", cc.custom_folder_path, OMNI_PATH_SEP, base);
        omni_file_copy(clip->file_path, clip->local_export_uri);
    }
}

static bool finalize_slot_locked(RecordingManager *rm, ActiveRecording *slot,
                                 RecordedClipEntity *out_clip) {
    if (!slot || !slot->active) return false;
    omni_mutex_lock(&slot->lock);
    int dur_s = mp4_muxer_close(&slot->muxer);
    int64_t wall_s = (omni_now_ms() - slot->started_at_ms) / 1000LL;
    if (wall_s > dur_s) dur_s = (int)wall_s;
    if (dur_s < 1) dur_s = 1;

    int64_t bytes = omni_file_size(slot->file_path);
    RecordedClipEntity clip;
    memset(&clip, 0, sizeof(clip));
    omni_strlcpy(clip.id, slot->clip_id, sizeof(clip.id));
    omni_strlcpy(clip.camera_id, slot->camera_id, sizeof(clip.camera_id));
    omni_strlcpy(clip.camera_name, slot->camera_name, sizeof(clip.camera_name));
    clip.timestamp_ms = slot->started_at_ms;
    clip.duration_seconds = dur_s;
    clip.file_size_mb = bytes > 0 ? ((float)bytes / (1024.0f * 1024.0f)) : 0.0f;
    clip.trigger_type = slot->trigger_type;
    clip.motion_score = slot->motion_score;
    omni_strlcpy(clip.file_path, slot->file_path, sizeof(clip.file_path));
    clip.cloud_sync_status = CLOUD_SYNC_LOCAL_ONLY;

    if (rm->rtsp) {
        rtsp_manager_set_recording_flag(rm->rtsp, slot->camera_id, false);
    }

    slot->active = false;
    if (rm->active_count > 0) rm->active_count--;
    omni_mutex_unlock(&slot->lock);
    if (out_clip) *out_clip = clip;
    return true;
}

void recorder_init(RecordingManager *rm, OmniDatabase *db, RtspStreamManager *rtsp) {
    memset(rm, 0, sizeof(*rm));
    rm->db = db;
    rm->rtsp = rtsp;
    omni_mutex_init(&rm->lock);
    omni_cond_init(&rm->sched_cond);
    for (int i = 0; i < OMNI_MAX_CAMERAS; i++) omni_mutex_init(&rm->slots[i].lock);
}

void recorder_destroy(RecordingManager *rm) {
    recorder_stop_all(rm);
    for (int i = 0; i < OMNI_MAX_CAMERAS; i++) omni_mutex_destroy(&rm->slots[i].lock);
    omni_cond_destroy(&rm->sched_cond);
    omni_mutex_destroy(&rm->lock);
}

void recorder_set_clip_callback(RecordingManager *rm, clip_finalized_cb cb, void *ud) {
    omni_mutex_lock(&rm->lock);
    rm->on_clip_finalized = cb;
    rm->on_clip_ud = ud;
    omni_mutex_unlock(&rm->lock);
}

bool recorder_start(RecordingManager *rm, const char *camera_id,
                    ClipTriggerType trigger, int motion_score) {
    CameraEntity cam;
    if (!db_get_camera(rm->db, camera_id, &cam)) return false;
    omni_mutex_lock(&rm->lock);
    bool ok = start_slot_locked(rm, &cam, trigger, motion_score);
    if (ok) omni_cond_signal(&rm->sched_cond);
    omni_mutex_unlock(&rm->lock);
    if (ok && trigger == CLIP_TRIGGER_MANUAL) {
        db_set_persisted_recording(rm->db, camera_id, true);
    }
    return ok;
}

bool recorder_stop(RecordingManager *rm, const char *camera_id) {
    RecordedClipEntity clip;
    bool finalized = false;
    clip_finalized_cb cb = NULL;
    void *ud = NULL;

    omni_mutex_lock(&rm->lock);
    ActiveRecording *slot = find_slot_locked(rm, camera_id);
    if (slot) {
        finalized = finalize_slot_locked(rm, slot, &clip);
        cb = rm->on_clip_finalized;
        ud = rm->on_clip_ud;
    }
    omni_mutex_unlock(&rm->lock);

    db_set_persisted_recording(rm->db, camera_id, false);

    if (finalized) {
        export_clip_to_custom_folder(rm->db, &clip);
        db_upsert_clip(rm->db, &clip);
        if (cb) cb(&clip, ud);
    }
    return finalized;
}

bool recorder_is_recording(RecordingManager *rm, const char *camera_id) {
    omni_mutex_lock(&rm->lock);
    bool active = find_slot_locked(rm, camera_id) != NULL;
    omni_mutex_unlock(&rm->lock);
    return active;
}

int recorder_active_count(RecordingManager *rm) {
    omni_mutex_lock(&rm->lock);
    int c = 0;
    for (int i = 0; i < OMNI_MAX_CAMERAS; i++) if (rm->slots[i].active) c++;
    omni_mutex_unlock(&rm->lock);
    return c;
}

void recorder_on_nalu(RecordingManager *rm, const char *camera_id,
                      const uint8_t *nalu, size_t len, int64_t pts_ms) {
    /* Lock-free fast path: 0 mutex acquisitions across all cameras when nothing is recording! */
    if (rm->active_count == 0) return;
    /* Acquire per-camera slot lock & release global rm->lock BEFORE disk I/O so cameras NEVER block each other! */
    omni_mutex_lock(&rm->lock);
    ActiveRecording *slot = find_slot_locked(rm, camera_id);
    if (slot) omni_mutex_lock(&slot->lock);
    omni_mutex_unlock(&rm->lock);
    if (slot) {
        if (slot->active && strcmp(slot->camera_id, camera_id) == 0) {
            mp4_muxer_write_nalu(&slot->muxer, nalu, len, pts_ms);
        }
        omni_mutex_unlock(&slot->lock);
    }
}

static bool schedule_targets_camera(const RecordingScheduleEntity *s, const char *cam_id) {
    if (!s->target_camera_ids[0] || omni_strcasecmp(s->target_camera_ids, "ALL") == 0)
        return true;
    size_t clen = strlen(cam_id);
    const char *p = s->target_camera_ids;
    while (*p) {
        while (*p == ' ' || *p == ',') p++;
        const char *end = p;
        while (*end && *end != ',') end++;
        const char *trim_end = end;
        while (trim_end > p && trim_end[-1] == ' ') trim_end--;
        if ((size_t)(trim_end - p) == clen && memcmp(p, cam_id, clen) == 0) return true;
        p = (*end == ',') ? (end + 1) : end;
    }
    return false;
}

static bool recorder_is_scheduled_recording(RecordingManager *rm, const char *camera_id) {
    omni_mutex_lock(&rm->lock);
    ActiveRecording *slot = find_slot_locked(rm, camera_id);
    bool is_sched = (slot != NULL && slot->trigger_type == CLIP_TRIGGER_SCHEDULED);
    omni_mutex_unlock(&rm->lock);
    return is_sched;
}

static void *scheduler_worker(void *arg) {
    RecordingManager *rm = (RecordingManager *)arg;
    int64_t last_retention_ms = 0;

    RecordedClipEntity *finished = (RecordedClipEntity *)calloc(OMNI_MAX_CAMERAS, sizeof(RecordedClipEntity));
    RecordingScheduleEntity *scheds = (RecordingScheduleEntity *)calloc(OMNI_MAX_SCHEDULES, sizeof(RecordingScheduleEntity));
    CameraEntity *cams = (CameraEntity *)calloc(OMNI_MAX_CAMERAS, sizeof(CameraEntity));
    if (!finished || !scheds || !cams) {
        free(finished); free(scheds); free(cams);
        return NULL;
    }

    while (rm->running) {
        int64_t now = omni_now_ms();
        CloudConfigEntity cc;
        db_get_cloud_config(rm->db, &cc);
        int64_t chunk_ms = cloud_config_chunk_ms(&cc);

        int finished_count = 0;
        char rotate_cams[OMNI_MAX_CAMERAS][64];
        ClipTriggerType rotate_trigs[OMNI_MAX_CAMERAS];
        int rotate_count = 0;

        omni_mutex_lock(&rm->lock);
        for (int i = 0; i < OMNI_MAX_CAMERAS; i++) {
            ActiveRecording *slot = &rm->slots[i];
            if (!slot->active) continue;
            if (slot->expires_at_ms > 0 && now >= slot->expires_at_ms) {
                if (finalize_slot_locked(rm, slot, &finished[finished_count])) finished_count++;
            } else if ((now - slot->started_at_ms) >= chunk_ms) {
                omni_strlcpy(rotate_cams[rotate_count], slot->camera_id, 64);
                rotate_trigs[rotate_count] = slot->trigger_type;
                rotate_count++;
                if (finalize_slot_locked(rm, slot, &finished[finished_count])) finished_count++;
            }
        }
        clip_finalized_cb cb = rm->on_clip_finalized;
        void *ud = rm->on_clip_ud;
        omni_mutex_unlock(&rm->lock);

        /* Resume rotated recordings FIRST (zero gap!), then export & save finalized clips outside rm->lock! */
        for (int i = 0; i < rotate_count; i++) {
            recorder_start(rm, rotate_cams[i], rotate_trigs[i], 0);
        }
        for (int i = 0; i < finished_count; i++) {
            export_clip_to_custom_folder(rm->db, &finished[i]);
            db_upsert_clip(rm->db, &finished[i]);
            if (cb) cb(&finished[i], ud);
        }

        /* 2. Weekly schedules evaluation (start AND stop when window closes!) */
        time_t tnow = (time_t)(now / 1000LL);
        struct tm lt;
#ifdef _WIN32
        localtime_s(&lt, &tnow);
#else
        localtime_r(&tnow, &lt);
#endif
        int sn = db_get_schedules(rm->db, scheds, OMNI_MAX_SCHEDULES);
        int cn = db_get_cameras(rm->db, cams, OMNI_MAX_CAMERAS);

        for (int ci = 0; ci < cn; ci++) {
            if (!cams[ci].is_enabled) continue;
            bool should_continuous = false;
            for (int si = 0; si < sn; si++) {
                if (scheds[si].mode == RECORDING_MODE_CONTINUOUS &&
                    schedule_targets_camera(&scheds[si], cams[ci].id) &&
                    schedule_matches_time(&scheds[si], lt.tm_wday, lt.tm_hour, lt.tm_min)) {
                    should_continuous = true;
                    break;
                }
            }
            if (should_continuous && !recorder_is_recording(rm, cams[ci].id)) {
                recorder_start(rm, cams[ci].id, CLIP_TRIGGER_SCHEDULED, 0);
            } else if (!should_continuous && recorder_is_scheduled_recording(rm, cams[ci].id)) {
                recorder_stop(rm, cams[ci].id);
            }
        }

        /* 3. Rolling retention pruning every 60s */
        if (now - last_retention_ms >= 60000LL) {
            retention_prune_clips(rm->db, &cc);
            last_retention_ms = now;
        }

        /* Event-driven condvar wait: 2s when recording active, 15s when idle (150x fewer wakeups!) */
        omni_mutex_lock(&rm->lock);
        if (rm->running) {
            bool has_active = false;
            for (int i = 0; i < OMNI_MAX_CAMERAS; i++) {
                if (rm->slots[i].active) { has_active = true; break; }
            }
            omni_cond_timedwait(&rm->sched_cond, &rm->lock, has_active ? 2000 : 15000);
        }
        omni_mutex_unlock(&rm->lock);
    }
    free(finished); free(scheds); free(cams);
    return NULL;
}

void recorder_start_scheduler(RecordingManager *rm) {
    if (rm->sched_started) return;
    rm->running = true;
    if (omni_thread_create(&rm->sched_thread, scheduler_worker, rm)) {
        rm->sched_started = true;
    }
}

void recorder_stop_all(RecordingManager *rm) {
    omni_mutex_lock(&rm->lock);
    rm->running = false;
    omni_cond_broadcast(&rm->sched_cond);
    omni_mutex_unlock(&rm->lock);
    if (rm->sched_started) {
        omni_thread_join(rm->sched_thread);
        rm->sched_started = false;
    }
    RecordedClipEntity *finished = (RecordedClipEntity *)calloc(OMNI_MAX_CAMERAS, sizeof(RecordedClipEntity));
    int count = 0;
    omni_mutex_lock(&rm->lock);
    for (int i = 0; i < OMNI_MAX_CAMERAS; i++) {
        if (rm->slots[i].active) {
            if (finished && finalize_slot_locked(rm, &rm->slots[i], &finished[count])) count++;
        }
    }
    omni_mutex_unlock(&rm->lock);
    for (int i = 0; i < count; i++) {
        export_clip_to_custom_folder(rm->db, &finished[i]);
        db_upsert_clip(rm->db, &finished[i]);
    }
    free(finished);
}
