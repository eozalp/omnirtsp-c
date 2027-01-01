#ifndef OMNI_RTSP_CLIENT_H
#define OMNI_RTSP_CLIENT_H

#include "omnirtsp.h"
#include "platform.h"
#include "media_decoder.h"

typedef void (*rtsp_nalu_cb)(const char *camera_id, const uint8_t *nalu, size_t len,
                             int64_t pts_ms, void *ud);
typedef void (*rtsp_decoded_cb)(const char *camera_id, const uint8_t *rgb64x36,
                                const uint8_t *jpeg, size_t jpeg_len, void *ud);

typedef struct {
    char scheme[16];
    char user[128];
    char pass[128];
    char host[256];
    int port;
    char path[256];
} RtspParsedUrl;

typedef struct {
    bool in_use;
    CameraEntity camera;
    StreamTelemetry telemetry;
    omni_mutex_t lock;
    omni_thread_t thread;
    volatile bool running;
    bool thread_started;

    /* Latest cached VPS/SPS/PPS (H.264 + H.265 HEVC) */
    bool is_hevc;
    uint8_t vps[256];
    size_t vps_len;
    uint8_t sps[256];
    size_t sps_len;
    uint8_t pps[256];
    size_t pps_len;

    /* Latest cached JPEG frame (in-memory from persistent decoder) */
    uint8_t *last_jpeg;
    size_t last_jpeg_len;
    int64_t last_jpeg_ms;

    /* Latest live fMP4 media segment for WebSocket MSE subscribers */
    uint8_t *last_fmp4_seg;
    size_t last_fmp4_len;
    bool last_fmp4_is_keyframe;
    uint32_t fmp4_seq;
    uint64_t fmp4_base_ts;
    int64_t last_fmp4_pts_ms;

    OmniMediaDecoder *decoder;

    rtsp_nalu_cb on_nalu;
    void *on_nalu_ud;
    rtsp_decoded_cb on_decoded;
    void *on_decoded_ud;
} RtspCameraStream;

typedef struct {
    RtspCameraStream streams[OMNI_MAX_CAMERAS];
    int count;
    omni_mutex_t lock;
    bool has_ffmpeg;
    rtsp_nalu_cb on_nalu;
    void *on_nalu_ud;
    rtsp_decoded_cb on_decoded;
    void *on_decoded_ud;
} RtspStreamManager;

bool rtsp_parse_url(const char *url, RtspParsedUrl *out);
void rtsp_manager_init(RtspStreamManager *mgr);
void rtsp_manager_destroy(RtspStreamManager *mgr);
void rtsp_manager_set_callbacks(RtspStreamManager *mgr, rtsp_nalu_cb nalu_cb, void *nalu_ud,
                                rtsp_decoded_cb dec_cb, void *dec_ud);

void rtsp_manager_sync_camera(RtspStreamManager *mgr, const CameraEntity *cam);
void rtsp_manager_remove_camera(RtspStreamManager *mgr, const char *camera_id);
void rtsp_manager_stop_all(RtspStreamManager *mgr);

bool rtsp_manager_get_telemetry(RtspStreamManager *mgr, const char *camera_id, StreamTelemetry *out);
void rtsp_manager_set_recording_flag(RtspStreamManager *mgr, const char *camera_id, bool rec);
bool rtsp_manager_get_sps_pps(RtspStreamManager *mgr, const char *camera_id,
                              uint8_t *sps, size_t *sps_len, uint8_t *pps, size_t *pps_len);
bool rtsp_manager_get_hevc_info(RtspStreamManager *mgr, const char *camera_id,
                                bool *out_is_hevc, uint8_t *vps, size_t *vps_len);

/* Grab latest in-memory JPEG frame */
bool rtsp_manager_capture_jpeg(RtspStreamManager *mgr, const char *camera_id,
                               uint8_t **out_jpeg, size_t *out_len);

/* Copy latest live fMP4 segment if seq > *last_seq (for zero-latency WebSocket MSE live streaming) */
bool rtsp_manager_get_fmp4_segment(RtspStreamManager *mgr, const char *camera_id,
                                   uint32_t *in_out_seq, bool *out_is_keyframe,
                                   uint8_t **out_buf, size_t *out_len);

#endif /* OMNI_RTSP_CLIENT_H */
