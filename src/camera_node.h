#ifndef OMNI_CAMERA_NODE_H
#define OMNI_CAMERA_NODE_H

#include "omnirtsp.h"
#include "db.h"
#include "platform.h"

typedef struct {
    ThermalGuardLevel level;
    int target_width;
    int target_height;
    int target_fps;
    int target_bitrate_kbps;
    bool low_battery_warning;
} NodeThermalDecision;

typedef struct {
    OmniDatabase *db;
    omni_mutex_t lock;
    omni_socket_t rtsp_listen;
    omni_socket_t ctrl_listen;
    omni_thread_t rtsp_thread;
    omni_thread_t ctrl_thread;
    volatile bool running;
    bool started;
    int active_rtsp_clients;
    bool torch_enabled;
    bool siren_active;
    float zoom_ratio;
    int64_t started_at_ms;
    uint64_t frames_sent;
} CameraNodeServer;

/* Pure thermal & battery guard evaluation (matches NodeThermalGuard in Kotlin) */
NodeThermalDecision node_evaluate_thermal(float temp_c, int battery_pct, bool is_charging,
                                          int base_w, int base_h, int base_fps, int base_kbps,
                                          bool guard_enabled);

void camera_node_init(CameraNodeServer *srv, OmniDatabase *db);
void camera_node_destroy(CameraNodeServer *srv);
bool camera_node_start(CameraNodeServer *srv);
void camera_node_stop(CameraNodeServer *srv);
bool camera_node_command(CameraNodeServer *srv, const char *cmd, const char *value,
                         char *out_msg, size_t msg_cap);

#endif /* OMNI_CAMERA_NODE_H */
