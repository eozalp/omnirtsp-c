#include "mp4_muxer.h"
#include "platform.h"
#include <stdlib.h>
#include <string.h>

/* Dynamic byte buffer for building ISO BMFF boxes in memory */
typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
    bool oom;
} ByteBuf;

static void bb_init(ByteBuf *b, size_t cap) {
    b->len = 0;
    b->cap = cap > 0 ? cap : 1024;
    b->data = (uint8_t *)malloc(b->cap);
    b->oom = (b->data == NULL);
    if (b->oom) b->cap = 0;
}

static void bb_reserve(ByteBuf *b, size_t extra) {
    if (b->oom || b->len + extra <= b->cap) return;
    size_t nc = b->cap ? b->cap * 2 : 1024;
    while (nc < b->len + extra) nc *= 2;
    uint8_t *p = (uint8_t *)realloc(b->data, nc);
    if (!p) { b->oom = true; return; }
    b->data = p;
    b->cap = nc;
}

static void bb_bytes(ByteBuf *b, const void *src, size_t n) {
    bb_reserve(b, n);
    if (b->oom) return;
    memcpy(b->data + b->len, src, n);
    b->len += n;
}

static void bb_u8(ByteBuf *b, uint8_t v) { bb_bytes(b, &v, 1); }
static void bb_u16(ByteBuf *b, uint16_t v) {
    uint8_t t[2] = { (uint8_t)(v >> 8), (uint8_t)(v) };
    bb_bytes(b, t, 2);
}
static void bb_u32(ByteBuf *b, uint32_t v) {
    uint8_t t[4] = { (uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)(v) };
    bb_bytes(b, t, 4);
}
static void bb_u64(ByteBuf *b, uint64_t v) {
    bb_u32(b, (uint32_t)(v >> 32));
    bb_u32(b, (uint32_t)(v & 0xFFFFFFFFULL));
}
static void bb_zeros(ByteBuf *b, size_t n) {
    bb_reserve(b, n);
    if (b->oom) return;
    memset(b->data + b->len, 0, n);
    b->len += n;
}
static size_t bb_box_begin(ByteBuf *b, const char tag[4]) {
    size_t pos = b->len;
    bb_u32(b, 0);
    bb_bytes(b, tag, 4);
    return pos;
}
static void bb_box_end(ByteBuf *b, size_t pos) {
    if (b->oom || pos + 4 > b->len) return;
    uint32_t sz = (uint32_t)(b->len - pos);
    b->data[pos]     = (uint8_t)(sz >> 24);
    b->data[pos + 1] = (uint8_t)(sz >> 16);
    b->data[pos + 2] = (uint8_t)(sz >> 8);
    b->data[pos + 3] = (uint8_t)(sz);
}

static const uint8_t FALLBACK_SPS[] = { 0x67, 0x42, 0xC0, 0x1F, 0xDA, 0x01, 0x40, 0x16, 0xEC, 0x04, 0x40 };
static const uint8_t FALLBACK_PPS[] = { 0x68, 0xCE, 0x3C, 0x80 };

static uint8_t *fmp4_build_init_internal(uint32_t width, uint32_t height, bool is_hevc,
                                         const uint8_t *vps, size_t vps_len,
                                         const uint8_t *sps, size_t sps_len,
                                         const uint8_t *pps, size_t pps_len,
                                         size_t *out_len) {
    if (!is_hevc) {
        if (!sps || sps_len == 0) { sps = FALLBACK_SPS; sps_len = sizeof(FALLBACK_SPS); }
        if (!pps || pps_len == 0) { pps = FALLBACK_PPS; pps_len = sizeof(FALLBACK_PPS); }
    }
    if (width == 0) width = 1280;
    if (height == 0) height = 720;

    ByteBuf b;
    bb_init(&b, 1024);

    /* ftyp */
    size_t ftyp = bb_box_begin(&b, "ftyp");
    bb_bytes(&b, "isom", 4);
    bb_u32(&b, 0x200);
    bb_bytes(&b, "isomiso5iso6mp41", 16);
    bb_box_end(&b, ftyp);

    /* moov */
    size_t moov = bb_box_begin(&b, "moov");

    /* mvhd */
    size_t mvhd = bb_box_begin(&b, "mvhd");
    bb_u32(&b, 0);
    bb_u32(&b, 0); bb_u32(&b, 0);
    bb_u32(&b, 90000);
    bb_u32(&b, 0); /* unknown duration for fragmented */
    bb_u32(&b, 0x00010000);
    bb_u16(&b, 0x0100);
    bb_zeros(&b, 10);
    static const uint32_t unity[9] = { 0x00010000,0,0, 0,0x00010000,0, 0,0,0x40000000 };
    for (int i = 0; i < 9; i++) bb_u32(&b, unity[i]);
    bb_zeros(&b, 24);
    bb_u32(&b, 2);
    bb_box_end(&b, mvhd);

    /* trak */
    size_t trak = bb_box_begin(&b, "trak");
    size_t tkhd = bb_box_begin(&b, "tkhd");
    bb_u32(&b, 0x00000003);
    bb_u32(&b, 0); bb_u32(&b, 0);
    bb_u32(&b, 1); /* track_id = 1 */
    bb_u32(&b, 0);
    bb_u32(&b, 0);
    bb_zeros(&b, 16);
    for (int i = 0; i < 9; i++) bb_u32(&b, unity[i]);
    bb_u32(&b, width << 16);
    bb_u32(&b, height << 16);
    bb_box_end(&b, tkhd);

    size_t mdia = bb_box_begin(&b, "mdia");
    size_t mdhd = bb_box_begin(&b, "mdhd");
    bb_u32(&b, 0); bb_u32(&b, 0); bb_u32(&b, 0);
    bb_u32(&b, 90000);
    bb_u32(&b, 0);
    bb_u16(&b, 0x55C4); bb_u16(&b, 0);
    bb_box_end(&b, mdhd);

    size_t hdlr = bb_box_begin(&b, "hdlr");
    bb_u32(&b, 0); bb_u32(&b, 0);
    bb_bytes(&b, "vide", 4);
    bb_zeros(&b, 12);
    bb_bytes(&b, "VideoHandler\0", 13);
    bb_box_end(&b, hdlr);

    size_t minf = bb_box_begin(&b, "minf");
    size_t vmhd = bb_box_begin(&b, "vmhd");
    bb_u32(&b, 1); bb_zeros(&b, 8);
    bb_box_end(&b, vmhd);

    size_t dinf = bb_box_begin(&b, "dinf");
    size_t dref = bb_box_begin(&b, "dref");
    bb_u32(&b, 0); bb_u32(&b, 1);
    size_t url = bb_box_begin(&b, "url ");
    bb_u32(&b, 1);
    bb_box_end(&b, url);
    bb_box_end(&b, dref);
    bb_box_end(&b, dinf);

    size_t stbl = bb_box_begin(&b, "stbl");
    size_t stsd = bb_box_begin(&b, "stsd");
    bb_u32(&b, 0); bb_u32(&b, 1);
    size_t ventry = bb_box_begin(&b, is_hevc ? "hvc1" : "avc1");
    bb_zeros(&b, 6);
    bb_u16(&b, 1);
    bb_zeros(&b, 16);
    bb_u16(&b, (uint16_t)width);
    bb_u16(&b, (uint16_t)height);
    bb_u32(&b, 0x00480000); bb_u32(&b, 0x00480000);
    bb_u32(&b, 0); bb_u16(&b, 1);
    bb_zeros(&b, 32);
    bb_u16(&b, 0x0018); bb_u16(&b, 0xFFFF);

    if (is_hevc) {
        /* ISO/IEC 14496-15 hvcC (HEVC Decoder Configuration Record) */
        size_t hvcc = bb_box_begin(&b, "hvcC");
        bb_u8(&b, 1);       /* configurationVersion */
        bb_u8(&b, 0x01);    /* Main profile */
        bb_u32(&b, 0x60000000U); /* profile_compatibility_flags */
        bb_u8(&b, 0xB0); bb_zeros(&b, 5); /* constraint_indicator_flags */
        bb_u8(&b, 93);      /* general_level_idc (L3.1) */
        bb_u16(&b, 0xF000); /* min_spatial_segmentation_idc */
        bb_u8(&b, 0xFC);    /* parallelismType */
        bb_u8(&b, 0xFD);    /* chromaFormat = 4:2:0 */
        bb_u8(&b, 0xF8);    /* bitDepthLumaMinus8 = 0 */
        bb_u8(&b, 0xF8);    /* bitDepthChromaMinus8 = 0 */
        bb_u16(&b, 0);      /* avgFrameRate */
        bb_u8(&b, 0x0F);    /* lengthSizeMinusOne = 3 (4-byte NAL length) */
        uint8_t n_arrays = (uint8_t)((vps && vps_len ? 1 : 0) + (sps && sps_len ? 1 : 0) + (pps && pps_len ? 1 : 0));
        bb_u8(&b, n_arrays);
        if (vps && vps_len) { bb_u8(&b, 0xA0); bb_u16(&b, 1); bb_u16(&b, (uint16_t)vps_len); bb_bytes(&b, vps, vps_len); }
        if (sps && sps_len) { bb_u8(&b, 0xA1); bb_u16(&b, 1); bb_u16(&b, (uint16_t)sps_len); bb_bytes(&b, sps, sps_len); }
        if (pps && pps_len) { bb_u8(&b, 0xA2); bb_u16(&b, 1); bb_u16(&b, (uint16_t)pps_len); bb_bytes(&b, pps, pps_len); }
        bb_box_end(&b, hvcc);
    } else {
        size_t avcc = bb_box_begin(&b, "avcC");
        bb_u8(&b, 1);
        bb_u8(&b, sps_len > 1 ? sps[1] : 0x42);
        bb_u8(&b, sps_len > 2 ? sps[2] : 0xC0);
        bb_u8(&b, sps_len > 3 ? sps[3] : 0x1F);
        bb_u8(&b, 0xFF);
        bb_u8(&b, 0xE1);
        bb_u16(&b, (uint16_t)sps_len);
        bb_bytes(&b, sps, sps_len);
        bb_u8(&b, 1);
        bb_u16(&b, (uint16_t)pps_len);
        bb_bytes(&b, pps, pps_len);
        bb_box_end(&b, avcc);
    }
    bb_box_end(&b, ventry);
    bb_box_end(&b, stsd);

    /* Empty sample tables (samples live in moof/mdat fragments) */
    size_t stts = bb_box_begin(&b, "stts"); bb_u32(&b, 0); bb_u32(&b, 0); bb_box_end(&b, stts);
    size_t stsc = bb_box_begin(&b, "stsc"); bb_u32(&b, 0); bb_u32(&b, 0); bb_box_end(&b, stsc);
    size_t stsz = bb_box_begin(&b, "stsz"); bb_u32(&b, 0); bb_u32(&b, 0); bb_u32(&b, 0); bb_box_end(&b, stsz);
    size_t stco = bb_box_begin(&b, "stco"); bb_u32(&b, 0); bb_u32(&b, 0); bb_box_end(&b, stco);

    bb_box_end(&b, stbl);
    bb_box_end(&b, minf);
    bb_box_end(&b, mdia);
    bb_box_end(&b, trak);

    /* mvex + trex (required for fragmented MP4 / MSE) */
    size_t mvex = bb_box_begin(&b, "mvex");
    size_t trex = bb_box_begin(&b, "trex");
    bb_u32(&b, 0); /* version + flags */
    bb_u32(&b, 1); /* track_id */
    bb_u32(&b, 1); /* default_sample_description_index */
    bb_u32(&b, 3600); /* default_sample_duration */
    bb_u32(&b, 0); /* default_sample_size */
    bb_u32(&b, 0); /* default_sample_flags */
    bb_box_end(&b, trex);
    bb_box_end(&b, mvex);

    bb_box_end(&b, moov);

    if (b.oom) { free(b.data); *out_len = 0; return NULL; }
    *out_len = b.len;
    return b.data;
}

uint8_t *fmp4_build_init_segment(uint32_t width, uint32_t height,
                                 const uint8_t *sps, size_t sps_len,
                                 const uint8_t *pps, size_t pps_len,
                                 size_t *out_len) {
    return fmp4_build_init_internal(width, height, false, NULL, 0, sps, sps_len, pps, pps_len, out_len);
}

uint8_t *fmp4_build_init_segment_hevc(uint32_t width, uint32_t height,
                                      const uint8_t *vps, size_t vps_len,
                                      const uint8_t *sps, size_t sps_len,
                                      const uint8_t *pps, size_t pps_len,
                                      size_t *out_len) {
    return fmp4_build_init_internal(width, height, true, vps, vps_len, sps, sps_len, pps, pps_len, out_len);
}

/* Direct-to-FILE zero-copy fragment writer: writes moof header + mdat straight from sample_arena
 * -> 0 per-frame malloc/free and 0 extra multi-MB fragment copy during 24/7 recording! */
static bool fmp4_write_fragment_direct(FILE *fp, uint32_t seq_num, uint64_t base_decode_time,
                                       const Fmp4PendingSample *samples, size_t count,
                                       const uint8_t *arena) {
    if (!fp || count == 0) return false;
    size_t trun_size = 20 + count * 12;
    size_t traf_size = 8 + 16 + 20 + trun_size;
    size_t moof_size = 8 + 16 + traf_size;
    uint32_t data_off = (uint32_t)(moof_size + 8);
    uint64_t mdat_payload = 0;
    for (size_t i = 0; i < count; i++) mdat_payload += (uint64_t)samples[i].size + 4;

    ByteBuf hdr;
    bb_init(&hdr, moof_size + 16);
    size_t moof = bb_box_begin(&hdr, "moof");
    size_t mfhd = bb_box_begin(&hdr, "mfhd");
    bb_u32(&hdr, 0);
    bb_u32(&hdr, seq_num);
    bb_box_end(&hdr, mfhd);

    size_t traf = bb_box_begin(&hdr, "traf");
    size_t tfhd = bb_box_begin(&hdr, "tfhd");
    bb_u32(&hdr, 0x020000); /* default-base-is-moof */
    bb_u32(&hdr, 1);        /* track_id */
    bb_box_end(&hdr, tfhd);

    size_t tfdt = bb_box_begin(&hdr, "tfdt");
    bb_u32(&hdr, 0x01000000); /* version 1 (64-bit baseMediaDecodeTime) */
    bb_u64(&hdr, base_decode_time);
    bb_box_end(&hdr, tfdt);

    size_t trun = bb_box_begin(&hdr, "trun");
    bb_u32(&hdr, 0x000701);
    bb_u32(&hdr, (uint32_t)count);
    bb_u32(&hdr, data_off);
    for (size_t i = 0; i < count; i++) {
        bb_u32(&hdr, samples[i].duration_ts);
        bb_u32(&hdr, samples[i].size + 4);
        bb_u32(&hdr, samples[i].is_keyframe ? 0x02000000U : 0x01010000U);
    }
    bb_box_end(&hdr, trun);
    bb_box_end(&hdr, traf);
    bb_box_end(&hdr, moof);

    /* mdat box header (8 bytes) */
    bb_u32(&hdr, (uint32_t)(8 + mdat_payload));
    bb_bytes(&hdr, "mdat", 4);

    bool ok = !hdr.oom && fwrite(hdr.data, 1, hdr.len, fp) == hdr.len;
    free(hdr.data);
    if (!ok) return false;

    /* Stream sample payload straight from contiguous arena (already prefixed with 4-byte length!) */
    if (mdat_payload > 0 && fwrite(arena, 1, (size_t)mdat_payload, fp) != (size_t)mdat_payload) {
        return false;
    }
    fflush(fp);
    return true;
}

static inline void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

static inline void put_be64(uint8_t *p, uint64_t v) {
    put_be32(p, (uint32_t)(v >> 32));
    put_be32(p + 4, (uint32_t)(v & 0xFFFFFFFFULL));
}

bool fmp4_build_media_segment_into(uint32_t seq_num, uint64_t base_decode_time,
                                   const uint8_t *nalu, size_t nalu_len,
                                   uint32_t duration_ts, bool is_keyframe,
                                   uint8_t **io_buf, size_t *io_cap, size_t headroom,
                                   size_t *out_len) {
    /* Fixed 112-byte single-sample fMP4 header (100B moof + 12B mdat/len) + raw NALU */
    size_t seg_len = 112 + nalu_len;
    size_t need = headroom + seg_len;
    if (!*io_buf || *io_cap < need) {
        size_t nc = *io_cap ? *io_cap : 8192;
        while (nc < need) nc = (nc < 65536) ? (nc * 2) : (need + (need >> 2));
        uint8_t *nb = (uint8_t *)realloc(*io_buf, nc);
        if (!nb) { *out_len = 0; return false; }
        *io_buf = nb;
        *io_cap = nc;
    }

    uint32_t dur = duration_ts > 0 ? duration_ts : 3600;
    uint8_t *p = *io_buf + headroom;

    /* moof (100 bytes) */
    put_be32(p + 0, 100); memcpy(p + 4, "moof", 4);
    /* mfhd (16 bytes) */
    put_be32(p + 8, 16);  memcpy(p + 12, "mfhd", 4);
    put_be32(p + 16, 0);
    put_be32(p + 20, seq_num);
    /* traf (76 bytes) */
    put_be32(p + 24, 76); memcpy(p + 28, "traf", 4);
    /* tfhd (16 bytes) */
    put_be32(p + 32, 16); memcpy(p + 36, "tfhd", 4);
    put_be32(p + 40, 0x00020000U); /* default-base-is-moof */
    put_be32(p + 44, 1);           /* track_id */
    /* tfdt v1 (20 bytes) */
    put_be32(p + 48, 20); memcpy(p + 52, "tfdt", 4);
    put_be32(p + 56, 0x01000000U); /* version 1 */
    put_be64(p + 60, base_decode_time);
    /* trun (32 bytes): flags = data-offset|duration|size|flags */
    put_be32(p + 68, 32); memcpy(p + 72, "trun", 4);
    put_be32(p + 76, 0x000701U);
    put_be32(p + 80, 1);           /* sample_count = 1 */
    put_be32(p + 84, 108);         /* data_offset = moof(100) + mdat_hdr(8) */
    put_be32(p + 88, dur);
    put_be32(p + 92, (uint32_t)(nalu_len + 4));
    put_be32(p + 96, is_keyframe ? 0x02000000U : 0x01010000U);
    /* mdat (12 + nalu_len bytes) */
    put_be32(p + 100, (uint32_t)(12 + nalu_len)); memcpy(p + 104, "mdat", 4);
    put_be32(p + 108, (uint32_t)nalu_len);
    if (nalu_len > 0) memcpy(p + 112, nalu, nalu_len);

    *out_len = seg_len;
    return true;
}

uint8_t *fmp4_build_media_segment(uint32_t seq_num, uint64_t base_decode_time,
                                  const uint8_t *nalu, size_t nalu_len,
                                  uint32_t duration_ts, bool is_keyframe,
                                  size_t *out_len) {
    uint8_t *buf = NULL;
    size_t cap = 0;
    if (!fmp4_build_media_segment_into(seq_num, base_decode_time, nalu, nalu_len,
                                       duration_ts, is_keyframe, &buf, &cap, 0, out_len)) {
        free(buf);
        return NULL;
    }
    return buf;
}

bool mp4_muxer_open(OmniMp4Muxer *m, const char *path, uint32_t width, uint32_t height) {
    memset(m, 0, sizeof(*m));
    omni_strlcpy(m->file_path, path, sizeof(m->file_path));
    m->width = width > 0 ? width : 1280;
    m->height = height > 0 ? height : 720;
    m->timescale = 90000;
    m->seq_number = 1;
    m->last_pts_ms = -1;
    m->opened_at_ms = omni_monotonic_ms();
    m->fp = fopen(path, "wb");
    if (!m->fp) return false;
    setvbuf(m->fp, NULL, _IOFBF, 65536);
    m->pending_cap = 96;
    m->pending = (Fmp4PendingSample *)calloc(m->pending_cap, sizeof(Fmp4PendingSample));
    m->arena_cap = 262144; /* 256 KB reusable contiguous sample arena -> 0 malloc/free per recorded frame */
    m->sample_arena = (uint8_t *)malloc(m->arena_cap);
    if (!m->pending || !m->sample_arena) {
        free(m->pending); m->pending = NULL;
        free(m->sample_arena); m->sample_arena = NULL;
        fclose(m->fp); m->fp = NULL;
        return false;
    }
    return true;
}

void mp4_muxer_set_hevc(OmniMp4Muxer *m, bool is_hevc, const uint8_t *vps, size_t vps_len) {
    m->is_hevc = is_hevc;
    if (vps && vps_len > 0 && vps_len <= sizeof(m->vps)) {
        memcpy(m->vps, vps, vps_len);
        m->vps_len = vps_len;
    }
}

void mp4_muxer_set_sps_pps(OmniMp4Muxer *m, const uint8_t *sps, size_t sps_len,
                           const uint8_t *pps, size_t pps_len) {
    if (sps && sps_len > 0 && sps_len <= sizeof(m->sps)) {
        memcpy(m->sps, sps, sps_len);
        m->sps_len = sps_len;
    }
    if (pps && pps_len > 0 && pps_len <= sizeof(m->pps)) {
        memcpy(m->pps, pps, pps_len);
        m->pps_len = pps_len;
    }
}

static void ensure_init_written(OmniMp4Muxer *m) {
    if (m->init_written || !m->fp) return;
    size_t len = 0;
    uint8_t *init = m->is_hevc
        ? fmp4_build_init_segment_hevc(m->width, m->height,
                                       m->vps_len ? m->vps : NULL, m->vps_len,
                                       m->sps_len ? m->sps : NULL, m->sps_len,
                                       m->pps_len ? m->pps : NULL, m->pps_len, &len)
        : fmp4_build_init_segment(m->width, m->height,
                                  m->sps_len ? m->sps : NULL, m->sps_len,
                                  m->pps_len ? m->pps : NULL, m->pps_len, &len);
    if (init) {
        fwrite(init, 1, len, m->fp);
        fflush(m->fp);
        free(init);
        m->init_written = true;
    }
}

bool mp4_muxer_flush_fragment(OmniMp4Muxer *m) {
    if (!m || !m->fp || m->pending_count == 0) return true;
    ensure_init_written(m);
    fmp4_write_fragment_direct(m->fp, m->seq_number++, m->base_decode_time,
                               m->pending, m->pending_count, m->sample_arena);
    for (size_t i = 0; i < m->pending_count; i++) {
        m->base_decode_time += m->pending[i].duration_ts;
        m->total_duration_ts += m->pending[i].duration_ts;
    }
    m->pending_count = 0;
    m->arena_used = 0;
    m->frag_start_ms = 0;
    return true;
}

bool mp4_muxer_write_nalu(OmniMp4Muxer *m, const uint8_t *nalu, size_t len, int64_t pts_ms) {
    if (!m || !m->fp || !nalu || len == 0 || m->finalized) return false;
    if (len >= 4 && nalu[0] == 0 && nalu[1] == 0 && nalu[2] == 0 && nalu[3] == 1) {
        nalu += 4; len -= 4;
    } else if (len >= 3 && nalu[0] == 0 && nalu[1] == 0 && nalu[2] == 1) {
        nalu += 3; len -= 3;
    }
    if (len == 0) return false;

    bool is_key = false;
    if (m->is_hevc) {
        uint8_t htype = (uint8_t)((nalu[0] >> 1) & 0x3F);
        if (htype == 32) { mp4_muxer_set_hevc(m, true, nalu, len); return true; }
        if (htype == 33) { mp4_muxer_set_sps_pps(m, nalu, len, NULL, 0); return true; }
        if (htype == 34) { mp4_muxer_set_sps_pps(m, NULL, 0, nalu, len); return true; }
        if (htype > 21) return true;
        is_key = (htype >= 16 && htype <= 21);
    } else {
        uint8_t ntype = nalu[0] & 0x1F;
        if (ntype == 7) { mp4_muxer_set_sps_pps(m, nalu, len, NULL, 0); return true; }
        if (ntype == 8) { mp4_muxer_set_sps_pps(m, NULL, 0, nalu, len); return true; }
        if (ntype != 1 && ntype != 5) return true;
        is_key = (ntype == 5);
    }

    /* Start every recorded clip cleanly on an IDR keyframe (with 5s safety fallback) */
    if (!m->got_first_keyframe) {
        if (is_key || (omni_monotonic_ms() - m->opened_at_ms) >= 5000) {
            m->got_first_keyframe = true;
        } else {
            return true;
        }
    }

    /* Flush fragment at keyframe boundary or every 2 seconds for crash resilience */
    if (m->pending_count > 0 && ((is_key && m->pending_count >= 15) ||
        (m->frag_start_ms > 0 && (pts_ms - m->frag_start_ms) >= 2000))) {
        mp4_muxer_flush_fragment(m);
    }

    if (m->pending_count >= m->pending_cap) {
        size_t nc = m->pending_cap * 2;
        Fmp4PendingSample *np = (Fmp4PendingSample *)realloc(m->pending, nc * sizeof(Fmp4PendingSample));
        if (!np) return false;
        m->pending = np;
        m->pending_cap = nc;
    }

    size_t need_arena = m->arena_used + 4 + len;
    if (need_arena > m->arena_cap) {
        size_t nc = m->arena_cap ? m->arena_cap * 2 : 262144;
        while (nc < need_arena) nc *= 2;
        uint8_t *na = (uint8_t *)realloc(m->sample_arena, nc);
        if (!na) return false;
        m->sample_arena = na;
        m->arena_cap = nc;
    }

    uint32_t dur_ts = m->last_good_dur_ts ? m->last_good_dur_ts : 3000;
    if (m->last_pts_ms >= 0) {
        if (pts_ms == m->last_pts_ms) {
            dur_ts = 1; /* Multi-slice frame with identical timestamp */
        } else if (pts_ms > m->last_pts_ms) {
            int64_t d = pts_ms - m->last_pts_ms;
            if (d >= 5 && d < 2000) { dur_ts = (uint32_t)(d * 90); m->last_good_dur_ts = dur_ts; }
        }
    }
    m->last_pts_ms = pts_ms;
    if (m->pending_count == 0) m->frag_start_ms = pts_ms;

    /* Store 4-byte AVCC/HVCC length prefix + NALU directly in contiguous arena (single fwrite on flush!) */
    size_t off = m->arena_used;
    put_be32(m->sample_arena + off, (uint32_t)len);
    memcpy(m->sample_arena + off + 4, nalu, len);
    m->arena_used = need_arena;

    Fmp4PendingSample *s = &m->pending[m->pending_count++];
    s->arena_offset = off;
    s->size = (uint32_t)len;
    s->duration_ts = dur_ts;
    s->is_keyframe = is_key;
    return true;
}

int mp4_muxer_close(OmniMp4Muxer *m) {
    if (!m || !m->fp || m->finalized) return 0;
    m->finalized = true;
    ensure_init_written(m);
    mp4_muxer_flush_fragment(m);
    fflush(m->fp);
    fclose(m->fp);
    m->fp = NULL;
    free(m->pending);
    m->pending = NULL;
    free(m->sample_arena);
    m->sample_arena = NULL;
    m->arena_cap = 0;
    m->arena_used = 0;
    int dur_s = (int)(m->total_duration_ts / m->timescale);
    return dur_s > 0 ? dur_s : 1;
}
