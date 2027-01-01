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

#define OMNI_FMP4_RING_CAP 64

#define OMNI_FMP4_WS_HEADROOM 10

typedef struct {
    uint8_t *data;   /* Persistent buffer: [ws_off..10) = RFC 6455 header, [10..10+len) = fMP4 segment */
    size_t cap;
    size_t len;
    size_t ws_off;
    size_t ws_len;
    uint32_t seq;
    bool is_keyframe;
} Fmp4RingSlot;

typedef struct {
    bool in_use;
    CameraEntity camera;
    StreamTelemetry telemetry;
    omni_mutex_t lock;
    omni_cond_t fmp4_cond;
    omni_thread_t thread;
    volatile bool running;
    bool thread_started;

    /* Active sockets (protected by st->lock) so stop/edit interrupts blocking connect/recv in <1ms */
    omni_socket_t active_sock;
    omni_socket_t active_udp_sock;
    omni_socket_t active_rtcp_sock;

    /* Latest cached VPS/SPS/PPS (H.264 + H.265 HEVC) */
    bool is_hevc;
    uint8_t vps[256];
    size_t vps_len;
    uint8_t sps[256];
    size_t sps_len;
    uint8_t pps[256];
    size_t pps_len;

    /* Latest cached JPEG frame (on-demand only!) */
    uint8_t *last_jpeg;
    size_t last_jpeg_len;
    int64_t last_jpeg_ms;
    int64_t jpeg_demand_ms;

    /* Zero-drop, zero-malloc-in-steady-state 64-slot ring buffer of pre-framed WebSocket fMP4 segments */
    Fmp4RingSlot fmp4_ring[OMNI_FMP4_RING_CAP];
    uint8_t *fmp4_stage_buf; /* Owned exclusively by rtsp_stream_worker; pointer-swapped into ring slot */
    size_t fmp4_stage_cap;
    uint32_t fmp4_seq;
    uint64_t fmp4_base_ts;
    uint32_t last_rtp_ts;
    uint32_t last_good_dur_ts;
    bool has_last_rtp_ts;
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

/* Block (zero-CPU condvar wait up to timeout_ms) for next ordered fMP4 segment from 64-slot ring.
 * Never drops P-frames; if client fell >60 frames behind, cleanly resyncs to latest keyframe. */
bool rtsp_manager_wait_fmp4_segment(RtspStreamManager *mgr, const char *camera_id,
                                    uint32_t *in_out_seq, bool *out_is_keyframe,
                                    uint8_t **out_buf, size_t *out_len, int timeout_ms);
/* Zero-malloc-per-frame variant: copies fMP4 payload into caller-owned reusable buffer at offset headroom */
bool rtsp_manager_wait_fmp4_into(RtspStreamManager *mgr, const char *camera_id,
                                 uint32_t *in_out_seq, bool *out_is_keyframe,
                                 uint8_t **io_buf, size_t *io_cap, size_t headroom,
                                 size_t *out_len, int timeout_ms);
/* Fast O(1) slot lookup + lock-free-of-mgr-lock per-camera WebSocket wait (scales cleanly to N cameras!) */
int rtsp_manager_find_slot(RtspStreamManager *mgr, const char *camera_id);
bool rtsp_manager_wait_fmp4_slot_ws_into(RtspStreamManager *mgr, int slot_idx, const char *camera_id,
                                         uint32_t *in_out_seq, bool *out_is_keyframe,
                                         uint8_t **io_buf, size_t *io_cap,
                                         size_t *out_len, int timeout_ms);
/* Pre-framed WebSocket variant: copies ready-to-send RFC 6455 binary frame directly into io_buf */
bool rtsp_manager_wait_fmp4_ws_into(RtspStreamManager *mgr, const char *camera_id,
                                    uint32_t *in_out_seq, bool *out_is_keyframe,
                                    uint8_t **io_buf, size_t *io_cap,
                                    size_t *out_len, int timeout_ms);
/* Non-blocking compatibility wrapper */
bool rtsp_manager_get_fmp4_segment(RtspStreamManager *mgr, const char *camera_id,
                                   uint32_t *in_out_seq, bool *out_is_keyframe,
                                   uint8_t **out_buf, size_t *out_len);

#endif /* OMNI_RTSP_CLIENT_H */
