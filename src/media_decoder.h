#ifndef OMNI_MEDIA_DECODER_H
#define OMNI_MEDIA_DECODER_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

typedef struct OmniMediaDecoder OmniMediaDecoder;

typedef void (*decoded_frame_cb)(const uint8_t *rgb64x36,
                                 const uint8_t *jpeg_buf, size_t jpeg_len,
                                 int width, int height, void *ud);

/* Create persistent in-memory H.264/H.265 decoder (uses libavcodec+libswscale+libturbojpeg if built with them) */
OmniMediaDecoder *media_decoder_create(bool is_hevc);
void media_decoder_destroy(OmniMediaDecoder *dec);

/* Feed one raw Annex-B or length-less NALU; invokes cb when a decoded frame is ready.
 * Set need_jpeg=false to skip full-frame swscale + TurboJPEG encoding (saves ~95% CPU!). */
bool media_decoder_feed_nalu(OmniMediaDecoder *dec, const uint8_t *nalu, size_t len,
                             bool need_jpeg, decoded_frame_cb cb, void *ud);

/* Encode RGB24 buffer to JPEG in memory (uses libturbojpeg when available) */
bool media_encode_rgb24_jpeg(const uint8_t *rgb, int width, int height, int quality,
                             uint8_t **out_jpeg, size_t *out_len);

bool media_decoder_available(void);

#endif /* OMNI_MEDIA_DECODER_H */
