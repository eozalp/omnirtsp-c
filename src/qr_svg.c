#include "qr_svg.h"
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

/* Minimal, 100% offline ISO/IEC 18004 QR Code encoder (Versions 2, 3, 4; Byte mode; ECC-L; Mask 0).
 * Supports URLs up to 78 bytes (covers all LAN/VPN/custom Hub URLs) with 1 single RS block. */

static uint8_t gf_mul(uint8_t a, uint8_t b) {
    uint8_t r = 0;
    for (int i = 0; i < 8; i++) {
        if (b & 1) r ^= a;
        bool hi = (a & 0x80) != 0;
        a = (uint8_t)(a << 1);
        if (hi) a ^= 0x1D; /* x^8 + x^4 + x^3 + x^2 + 1 (0x11D) */
        b >>= 1;
    }
    return r;
}

static void rs_compute(const uint8_t *data, int data_len, uint8_t *ecc, int ecc_len) {
    /* Build generator polynomial prod_{i=0..ecc_len-1} (x - alpha^i) */
    uint8_t gen[32] = {0};
    gen[0] = 1;
    uint8_t alpha = 1;
    for (int i = 0; i < ecc_len; i++) {
        for (int j = i + 1; j >= 1; j--) {
            gen[j] = (uint8_t)(gen[j] ^ gf_mul(gen[j - 1], alpha));
        }
        alpha = gf_mul(alpha, 2);
    }
    memset(ecc, 0, (size_t)ecc_len);
    for (int i = 0; i < data_len; i++) {
        uint8_t factor = (uint8_t)(data[i] ^ ecc[0]);
        memmove(ecc, ecc + 1, (size_t)(ecc_len - 1));
        ecc[ecc_len - 1] = 0;
        for (int j = 0; j < ecc_len; j++) {
            ecc[j] = (uint8_t)(ecc[j] ^ gf_mul(gen[j + 1], factor));
        }
    }
}

typedef struct {
    int size;
    uint8_t mod[33][33];   /* 1 = dark, 0 = light */
    uint8_t func[33][33];  /* 1 = function/reserved module */
} QrGrid;

static void qr_set_func(QrGrid *g, int r, int c, bool dark) {
    if (r < 0 || c < 0 || r >= g->size || c >= g->size) return;
    g->mod[r][c] = dark ? 1 : 0;
    g->func[r][c] = 1;
}

static void qr_draw_finder(QrGrid *g, int r0, int c0) {
    for (int dr = -1; dr <= 7; dr++) {
        for (int dc = -1; dc <= 7; dc++) {
            int r = r0 + dr, c = c0 + dc;
            if (r < 0 || c < 0 || r >= g->size || c >= g->size) continue;
            bool in = (dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6);
            bool dark = in && (dr == 0 || dr == 6 || dc == 0 || dc == 6 ||
                               (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));
            qr_set_func(g, r, c, dark);
        }
    }
}

static void qr_draw_align(QrGrid *g, int cr, int cc) {
    for (int dr = -2; dr <= 2; dr++) {
        for (int dc = -2; dc <= 2; dc++) {
            int d = (dr < 0 ? -dr : dr);
            int e = (dc < 0 ? -dc : dc);
            int m = d > e ? d : e;
            qr_set_func(g, cr + dr, cc + dc, (m == 0 || m == 2));
        }
    }
}

static void qr_draw_format(QrGrid *g, uint16_t fmt) {
    /* ISO/IEC 18004 format info placement (bit 14 = MSB at (8,0) / (size-1,8)) */
    static const int r1[15] = { 8,8,8,8,8,8,8,8,7,5,4,3,2,1,0 };
    static const int c1[15] = { 0,1,2,3,4,5,7,8,8,8,8,8,8,8,8 };
    for (int i = 0; i < 15; i++) {
        bool bit = ((fmt >> (14 - i)) & 1) != 0;
        qr_set_func(g, r1[i], c1[i], bit);
        int r2 = (i < 7) ? (g->size - 1 - i) : 8;
        int c2 = (i < 7) ? 8 : (g->size - 15 + i);
        qr_set_func(g, r2, c2, bit);
    }
}

char *omni_qr_generate_svg(const char *text, size_t *out_len) {
    if (out_len) *out_len = 0;
    if (!text || !text[0]) return NULL;
    size_t len = strlen(text);
    if (len > 78) return NULL; /* never emit a truncated (wrong) URL */

    /* Pick smallest Version (2, 3, or 4) at ECC-L */
    int ver = (len <= 32) ? 2 : (len <= 53 ? 3 : 4);
    int size = 17 + ver * 4;              /* 25, 29, 33 */
    int data_cw = (ver == 2) ? 34 : (ver == 3 ? 55 : 80);
    int ecc_cw  = (ver == 2) ? 10 : (ver == 3 ? 15 : 20);
    int align_pos = (ver == 2) ? 18 : (ver == 3 ? 22 : 26);

    /* Pack bit stream: 4-bit Byte Mode (0100) + 8-bit length + bytes + terminator + pad */
    uint8_t cw[104];
    memset(cw, 0, sizeof(cw));
    int bit_pos = 0;
    #define PUSH_BITS(val, nbits) do { \
        for (int _b = (nbits) - 1; _b >= 0; _b--) { \
            if (((val) >> _b) & 1) cw[bit_pos >> 3] |= (uint8_t)(1U << (7 - (bit_pos & 7))); \
            bit_pos++; \
        } \
    } while (0)

    PUSH_BITS(0x4, 4);
    PUSH_BITS((int)len, 8);
    for (size_t i = 0; i < len; i++) PUSH_BITS((uint8_t)text[i], 8);
    int rem_bits = data_cw * 8 - bit_pos;
    int term = rem_bits < 4 ? rem_bits : 4;
    if (term > 0) PUSH_BITS(0, term);
    while (bit_pos & 7) PUSH_BITS(0, 1);
    int pad_idx = 0;
    while (bit_pos < data_cw * 8) {
        PUSH_BITS((pad_idx++ & 1) ? 0x11 : 0xEC, 8);
    }
    #undef PUSH_BITS

    rs_compute(cw, data_cw, cw + data_cw, ecc_cw);
    int total_bits = (data_cw + ecc_cw) * 8;

    QrGrid g;
    memset(&g, 0, sizeof(g));
    g.size = size;

    /* Timing patterns */
    for (int i = 0; i < size; i++) {
        qr_set_func(&g, 6, i, (i & 1) == 0);
        qr_set_func(&g, i, 6, (i & 1) == 0);
    }
    /* Finder patterns */
    qr_draw_finder(&g, 0, 0);
    qr_draw_finder(&g, 0, size - 7);
    qr_draw_finder(&g, size - 7, 0);
    /* Alignment pattern + dark module */
    qr_draw_align(&g, align_pos, align_pos);
    qr_set_func(&g, size - 8, 8, true);
    /* Format info: ECC-L + Mask 0 = 0x77C4 */
    qr_draw_format(&g, 0x77C4);

    /* Place data + ECC bits in standard 2-column upward/downward zigzag + Mask 0 ((r+c)%2==0) */
    int bi = 0;
    bool upward = true;
    for (int right = size - 1; right >= 1; right -= 2) {
        if (right == 6) right = 5;
        for (int step = 0; step < size; step++) {
            int r = upward ? (size - 1 - step) : step;
            for (int dx = 0; dx < 2; dx++) {
                int c = right - dx;
                if (g.func[r][c]) continue;
                bool dark = false;
                if (bi < total_bits) {
                    dark = ((cw[bi >> 3] >> (7 - (bi & 7))) & 1) != 0;
                    bi++;
                }
                if (((r + c) & 1) == 0) dark = !dark; /* Mask 0 */
                g.mod[r][c] = dark ? 1 : 0;
            }
        }
        upward = !upward;
    }

    /* Render crisp compact SVG path with 4-module white quiet zone */
    int quiet = 4;
    int vb = size + quiet * 2;
    size_t cap = 16384;
    char *svg = (char *)malloc(cap);
    if (!svg) return NULL;
    size_t pos = (size_t)snprintf(svg, cap,
        "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 %d %d' shape-rendering='crispEdges'>"
        "<rect width='100%%' height='100%%' fill='#ffffff'/>"
        "<path fill='#060B14' d='", vb, vb);

    for (int r = 0; r < size; r++) {
        for (int c = 0; c < size; c++) {
            if (!g.mod[r][c]) continue;
            if (pos + 40 >= cap) {
                cap *= 2;
                char *ns = (char *)realloc(svg, cap);
                if (!ns) { free(svg); return NULL; }
                svg = ns;
            }
            pos += (size_t)snprintf(svg + pos, cap - pos, "M%d,%dh1v1h-1z", c + quiet, r + quiet);
        }
    }
    pos += (size_t)snprintf(svg + pos, cap - pos, "'/></svg>");
    if (out_len) *out_len = pos;
    return svg;
}
