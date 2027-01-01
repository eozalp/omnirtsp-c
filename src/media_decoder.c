#include "media_decoder.h"
#include "platform.h"
#include <stdlib.h>
#include <string.h>

#ifdef OMNI_HAVE_TURBOJPEG
#include <turbojpeg.h>
#endif

#ifdef OMNI_HAVE_FFMPEG
#include <libavcodec/avcodec.h>
#include <libswscale/swscale.h>
#include <libavutil/imgutils.h>
#endif

struct OmniMediaDecoder {
    bool is_hevc;
    int64_t last_emit_ms;
#ifdef OMNI_HAVE_FFMPEG
    AVCodecContext *ctx;
    AVFrame *frame;
    AVPacket *pkt;
    struct SwsContext *sws_motion;
    struct SwsContext *sws_full;
    int last_w;
    int last_h;
#endif
};

bool media_decoder_available(void) {
#ifdef OMNI_HAVE_FFMPEG
    return true;
#else
    return false;
#endif
}

bool media_encode_rgb24_jpeg(const uint8_t *rgb, int width, int height, int quality,
                             uint8_t **out_jpeg, size_t *out_len) {
    *out_jpeg = NULL;
    *out_len = 0;
#ifdef OMNI_HAVE_TURBOJPEG
    tjhandle tj = tjInitCompress();
    if (!tj) return false;
    unsigned char *jbuf = NULL;
    unsigned long jsize = 0;
    int rc = tjCompress2(tj, rgb, width, 0, height, TJPF_RGB,
                         &jbuf, &jsize, TJSAMP_420,
                         quality > 0 ? quality : 78, TJFLAG_FASTDCT);
    tjDestroy(tj);
    if (rc == 0 && jbuf && jsize > 0) {
        *out_jpeg = (uint8_t *)malloc((size_t)jsize);
        if (*out_jpeg) {
            memcpy(*out_jpeg, jbuf, (size_t)jsize);
            *out_len = (size_t)jsize;
        }
        tjFree(jbuf);
        return *out_jpeg != NULL;
    }
    if (jbuf) tjFree(jbuf);
    return false;
#else
    (void)rgb; (void)width; (void)height; (void)quality;
    return false;
#endif
}

OmniMediaDecoder *media_decoder_create(bool is_hevc) {
    OmniMediaDecoder *dec = (OmniMediaDecoder *)calloc(1, sizeof(OmniMediaDecoder));
    if (!dec) return NULL;
    dec->is_hevc = is_hevc;
#ifdef OMNI_HAVE_FFMPEG
    const AVCodec *codec = avcodec_find_decoder(is_hevc ? AV_CODEC_ID_HEVC : AV_CODEC_ID_H264);
    if (codec) {
        dec->ctx = avcodec_alloc_context3(codec);
        if (dec->ctx) {
            dec->ctx->flags |= AV_CODEC_FLAG_LOW_DELAY;
            dec->ctx->skip_frame = AVDISCARD_NONKEY; /* Decode keyframes only -> ~95% less CPU */
            dec->ctx->thread_count = 1;
            if (avcodec_open2(dec->ctx, codec, NULL) == 0) {
                dec->frame = av_frame_alloc();
                dec->pkt = av_packet_alloc();
            } else {
                avcodec_free_context(&dec->ctx);
            }
        }
    }
#endif
    return dec;
}

void media_decoder_destroy(OmniMediaDecoder *dec) {
    if (!dec) return;
#ifdef OMNI_HAVE_FFMPEG
    if (dec->sws_motion) sws_freeContext(dec->sws_motion);
    if (dec->sws_full) sws_freeContext(dec->sws_full);
    if (dec->frame) av_frame_free(&dec->frame);
    if (dec->pkt) av_packet_free(&dec->pkt);
    if (dec->ctx) avcodec_free_context(&dec->ctx);
#endif
    free(dec);
}

bool media_decoder_feed_nalu(OmniMediaDecoder *dec, const uint8_t *nalu, size_t len,
                             bool need_jpeg, decoded_frame_cb cb, void *ud) {
    if (!dec || !nalu || len == 0) return false;
#ifdef OMNI_HAVE_FFMPEG
    if (!dec->ctx || !dec->frame || !dec->pkt) return false;
    /* Prepend 4-byte Annex-B start code for avcodec */
    uint8_t *annex = (uint8_t *)malloc(len + 4);
    if (!annex) return false;
    annex[0] = 0; annex[1] = 0; annex[2] = 0; annex[3] = 1;
    memcpy(annex + 4, nalu, len);

    dec->pkt->data = annex;
    dec->pkt->size = (int)(len + 4);
    int rc = avcodec_send_packet(dec->ctx, dec->pkt);
    free(annex);
    if (rc < 0) return false;

    bool got_any = false;
    while (avcodec_receive_frame(dec->ctx, dec->frame) == 0) {
        got_any = true;
        int64_t now = omni_monotonic_ms();
        if (!need_jpeg && now - dec->last_emit_ms < 500) continue; /* cap motion checks at 2 fps */
        dec->last_emit_ms = now;

        int w = dec->frame->width;
        int h = dec->frame->height;
        if (w <= 0 || h <= 0) continue;

        if (w != dec->last_w || h != dec->last_h) {
            if (dec->sws_motion) sws_freeContext(dec->sws_motion);
            if (dec->sws_full) sws_freeContext(dec->sws_full);
            dec->sws_motion = sws_getContext(w, h, (enum AVPixelFormat)dec->frame->format,
                                             64, 36, AV_PIX_FMT_RGB24, SWS_FAST_BILINEAR, NULL, NULL, NULL);
            int dst_w = w > 960 ? 960 : w;
            int dst_h = (h * dst_w) / w;
            dec->sws_full = sws_getContext(w, h, (enum AVPixelFormat)dec->frame->format,
                                           dst_w, dst_h, AV_PIX_FMT_RGB24, SWS_FAST_BILINEAR, NULL, NULL, NULL);
            dec->last_w = w;
            dec->last_h = h;
        }

        uint8_t rgb64[64 * 36 * 3];
        uint8_t *m_dst[1] = { rgb64 };
        int m_stride[1] = { 64 * 3 };
        if (dec->sws_motion) {
            sws_scale(dec->sws_motion, (const uint8_t *const *)dec->frame->data,
                      dec->frame->linesize, 0, h, m_dst, m_stride);
        }

        uint8_t *jpg = NULL;
        size_t jlen = 0;
        if (need_jpeg && dec->sws_full) {
            int dst_w = w > 960 ? 960 : w;
            int dst_h = (h * dst_w) / w;
            uint8_t *rgb_full = (uint8_t *)malloc((size_t)dst_w * (size_t)dst_h * 3);
            if (rgb_full) {
                uint8_t *f_dst[1] = { rgb_full };
                int f_stride[1] = { dst_w * 3 };
                sws_scale(dec->sws_full, (const uint8_t *const *)dec->frame->data,
                          dec->frame->linesize, 0, h, f_dst, f_stride);
                media_encode_rgb24_jpeg(rgb_full, dst_w, dst_h, 78, &jpg, &jlen);
                free(rgb_full);
            }
        }

        if (cb) cb(rgb64, jpg, jlen, w, h, ud);
        free(jpg);
    }
    return got_any;
#else
    (void)need_jpeg; (void)cb; (void)ud;
    return false;
#endif
}
