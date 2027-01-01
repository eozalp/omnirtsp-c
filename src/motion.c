#include "motion.h"
#include "crypto.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void motion_init(MotionEngine *me, OmniDatabase *db) {
    memset(me, 0, sizeof(*me));
    me->db = db;
    omni_mutex_init(&me->lock);
}

void motion_destroy(MotionEngine *me) {
    omni_mutex_destroy(&me->lock);
}

void motion_set_callback(MotionEngine *me, motion_trigger_cb cb, void *ud) {
    omni_mutex_lock(&me->lock);
    me->on_trigger = cb;
    me->on_trigger_ud = ud;
    omni_mutex_unlock(&me->lock);
}

int motion_sensitivity_to_threshold(int sensitivity) {
    if (sensitivity < 1) sensitivity = 1;
    if (sensitivity > 100) sensitivity = 100;
    return (int)(((100 - sensitivity) * 0.3f) + 3.0f);
}

MotionSeverity motion_classify_severity(int motion_score) {
    if (motion_score >= 45) return MOTION_SEVERITY_HIGH;
    if (motion_score >= 20) return MOTION_SEVERITY_MEDIUM;
    return MOTION_SEVERITY_LOW;
}

int motion_compute_score_rgb24(const uint8_t *rgb64x36, const uint8_t *prev_luma,
                               uint8_t *out_curr_luma) {
    int changed = 0;
    for (int i = 0; i < MOTION_GRID_PIXELS; i++) {
        int r = rgb64x36[i * 3 + 0];
        int g = rgb64x36[i * 3 + 1];
        int b = rgb64x36[i * 3 + 2];
        int y = (int)(0.299 * r + 0.587 * g + 0.114 * b);
        if (y < 0) y = 0;
        if (y > 255) y = 255;
        out_curr_luma[i] = (uint8_t)y;
        if (prev_luma) {
            int diff = y - (int)prev_luma[i];
            if (diff < 0) diff = -diff;
            if (diff > MOTION_LUMA_DELTA_THRESHOLD) changed++;
        }
    }
    if (!prev_luma) return 0;
    return (int)(((float)changed / (float)MOTION_GRID_PIXELS) * 100.0f);
}

static MotionCameraState *find_or_add_state(MotionEngine *me, const char *cam_id) {
    for (int i = 0; i < me->state_count; i++) {
        if (strcmp(me->states[i].camera_id, cam_id) == 0) return &me->states[i];
    }
    if (me->state_count >= OMNI_MAX_CAMERAS) return NULL;
    MotionCameraState *st = &me->states[me->state_count++];
    memset(st, 0, sizeof(*st));
    omni_strlcpy(st->camera_id, cam_id, sizeof(st->camera_id));
    return st;
}

bool motion_process_frame(MotionEngine *me, const CameraEntity *cam,
                          const uint8_t *rgb64x36,
                          const uint8_t *jpeg_snapshot, size_t jpeg_len,
                          MotionAlertEntity *out_alert) {
    if (!me || !cam || !rgb64x36 || !cam->is_motion_detection_enabled) return false;

    uint8_t curr_luma[MOTION_GRID_PIXELS];
    int score = 0;
    int threshold = motion_sensitivity_to_threshold(cam->motion_sensitivity);
    int64_t now = omni_now_ms();
    int64_t cooldown_ms = (int64_t)(cam->motion_cooldown_seconds > 0 ? cam->motion_cooldown_seconds : 10) * 1000LL;
    bool triggered = false;
    motion_trigger_cb cb = NULL;
    void *cb_ud = NULL;

    omni_mutex_lock(&me->lock);
    MotionCameraState *st = find_or_add_state(me, cam->id);
    if (st) {
        score = motion_compute_score_rgb24(rgb64x36, st->has_prev ? st->prev_luma : NULL, curr_luma);
        memcpy(st->prev_luma, curr_luma, sizeof(curr_luma));
        st->has_prev = true;
        if (score >= threshold && (now - st->last_trigger_ms) >= cooldown_ms) {
            st->last_trigger_ms = now;
            triggered = true;
            cb = me->on_trigger;
            cb_ud = me->on_trigger_ud;
        }
    }
    omni_mutex_unlock(&me->lock);

    if (!triggered) return false;

    MotionAlertEntity alert;
    memset(&alert, 0, sizeof(alert));
    omni_uuid_v4(alert.id);
    omni_strlcpy(alert.camera_id, cam->id, sizeof(alert.camera_id));
    omni_strlcpy(alert.camera_name, cam->name, sizeof(alert.camera_name));
    alert.timestamp_ms = now;
    alert.motion_level = score < 1 ? 1 : (score > 100 ? 100 : score);
    alert.severity = motion_classify_severity(alert.motion_level);
    snprintf(alert.description, sizeof(alert.description),
             "Motion detected: %d%% frame variance (threshold %d%%)",
             alert.motion_level, threshold);
    alert.is_read = false;

    if (jpeg_snapshot && jpeg_len > 0 && me->db) {
        char ts[32];
        omni_format_filename_ts(now, ts, sizeof(ts));
        snprintf(alert.snapshot_path, sizeof(alert.snapshot_path),
                 "%s%csnap_%s_%s.jpg", me->db->snapshots_dir, OMNI_PATH_SEP, cam->id, ts);
        omni_file_write_all(alert.snapshot_path, jpeg_snapshot, jpeg_len);
    }

    if (me->db) {
        db_add_alert(me->db, &alert);
    }
    if (out_alert) *out_alert = alert;
    if (cb) cb(cam, &alert, cb_ud);
    return true;
}
