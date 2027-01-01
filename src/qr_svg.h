#ifndef OMNI_QR_SVG_H
#define OMNI_QR_SVG_H

#include <stddef.h>

/* Generate an offline, self-contained ISO/IEC 18004 QR Code (Versions 2-4,
 * Byte mode, ECC-L, up to 78 bytes) as a heap-allocated SVG string.
 * Caller must free() the returned buffer. Returns NULL on error/too long. */
char *omni_qr_generate_svg(const char *text, size_t *out_len);

#endif /* OMNI_QR_SVG_H */
