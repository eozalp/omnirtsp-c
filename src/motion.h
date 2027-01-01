#ifndef OMNI_MOTION_H
#define OMNI_MOTION_H

#include "omnirtsp.h"
#include "db.h"

#define MOTION_GRID_W 64
#define MOTION_GRID_H 36
#define MOTION_GRID_PIXELS (MOTION_GRID_W * MOTION_GRID_H)
#define MOTION_LUMA_DELTA_THRESHOLD 25

typedef void (*motion_trigger_cb)(const CameraEntity *cam, const MotionAlertEntity *alert, void *ud);

typedef struct {
    char camera_id[64];
    bool has_prev;
    uint8_t prev_luma[MOTION_GRID_PIXELS];
    int64_t last_trigger_ms;
} MotionCameraState;

typedef struct {
    OmniDatabase *db;
    omni_mutex_t lock;
    MotionCameraState states[OMNI_MAX_CAMERAS];
    int state_count;
    motion_trigger_cb on_trigger;
    void *on_trigger_ud;
} MotionEngine;

void motion_init(MotionEngine *me, OmniDatabase *db);
void motion_destroy(MotionEngine *me);
void motion_set_callback(MotionEngine *me, motion_trigger_cb cb, void *ud);

/* Pure computation helper (testable): computes ITU-R BT.601 luminance from RGB24 64x36 frame
 * and returns motion score (0..100) vs prev_luma. */
int motion_compute_score_rgb24(const uint8_t *rgb64x36, const uint8_t *prev_luma,
                               uint8_t *out_curr_luma);
int motion_sensitivity_to_threshold(int sensitivity);
MotionSeverity motion_classify_severity(int motion_score);

/* Process a 64x36 RGB24 frame for camera; optional JPEG snapshot bytes to save on alert */
bool motion_process_frame(MotionEngine *me, const CameraEntity *cam,
                          const uint8_t *rgb64x36,
                          const uint8_t *jpeg_snapshot, size_t jpeg_len,
                          MotionAlertEntity *out_alert);

#endif /* OMNI_MOTION_H */
