#ifndef OMNI_MP4_MUXER_H
#define OMNI_MP4_MUXER_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>

typedef struct {
    size_t arena_offset;
    uint32_t size;
    uint32_t duration_ts;
    bool is_keyframe;
} Fmp4PendingSample;

typedef struct {
    FILE *fp;
    char file_path[512];
    uint32_t width;
    uint32_t height;
    uint32_t timescale; /* 90000 */

    bool is_hevc;
    uint8_t vps[256];
    size_t vps_len;
    uint8_t sps[256];
    size_t sps_len;
    uint8_t pps[256];
    size_t pps_len;
    bool init_written;
    bool got_first_keyframe;
    int64_t opened_at_ms;

    uint32_t seq_number;
    uint64_t base_decode_time;
    uint64_t total_duration_ts;
    uint32_t last_good_dur_ts;

    /* Zero-malloc-per-frame contiguous sample arena (reused across all fragments!) */
    uint8_t *sample_arena;
    size_t arena_used;
    size_t arena_cap;

    Fmp4PendingSample *pending;
    size_t pending_count;
    size_t pending_cap;
    int64_t frag_start_ms;
    int64_t last_pts_ms;
    bool finalized;
} OmniMp4Muxer;

/* Crash-proof Fragmented MP4 (fMP4) writer:
 * Writes ftyp + moov(mvex/trex) once SPS/PPS arrive, then flushes moof+mdat fragments
 * every ~2 seconds or on IDR keyframe. Even sudden power loss leaves all prior fragments playable! */
bool mp4_muxer_open(OmniMp4Muxer *m, const char *path, uint32_t width, uint32_t height);
void mp4_muxer_set_hevc(OmniMp4Muxer *m, bool is_hevc, const uint8_t *vps, size_t vps_len);
void mp4_muxer_set_sps_pps(OmniMp4Muxer *m, const uint8_t *sps, size_t sps_len,
                           const uint8_t *pps, size_t pps_len);
bool mp4_muxer_write_nalu(OmniMp4Muxer *m, const uint8_t *nalu, size_t len, int64_t pts_ms);
bool mp4_muxer_flush_fragment(OmniMp4Muxer *m);
int mp4_muxer_close(OmniMp4Muxer *m);

/* In-memory fMP4 generators for zero-latency WebSocket MSE live browser playback */
uint8_t *fmp4_build_init_segment(uint32_t width, uint32_t height,
                                 const uint8_t *sps, size_t sps_len,
                                 const uint8_t *pps, size_t pps_len,
                                 size_t *out_len);
uint8_t *fmp4_build_init_segment_hevc(uint32_t width, uint32_t height,
                                      const uint8_t *vps, size_t vps_len,
                                      const uint8_t *sps, size_t sps_len,
                                      const uint8_t *pps, size_t pps_len,
                                      size_t *out_len);
uint8_t *fmp4_build_media_segment(uint32_t seq_num, uint64_t base_decode_time,
                                  const uint8_t *nalu, size_t nalu_len,
                                  uint32_t duration_ts, bool is_keyframe,
                                  size_t *out_len);
/* Zero-allocation-in-steady-state media segment builder: writes 112+nalu_len fMP4 bytes at (*io_buf)+headroom */
bool fmp4_build_media_segment_into(uint32_t seq_num, uint64_t base_decode_time,
                                   const uint8_t *nalu, size_t nalu_len,
                                   uint32_t duration_ts, bool is_keyframe,
                                   uint8_t **io_buf, size_t *io_cap, size_t headroom,
                                   size_t *out_len);

#endif /* OMNI_MP4_MUXER_H */
