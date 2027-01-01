#include "rtsp_client.h"
#include "mp4_muxer.h"
#include "crypto.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

bool rtsp_parse_url(const char *url, RtspParsedUrl *out) {
    memset(out, 0, sizeof(*out));
    out->port = 554;
    omni_strlcpy(out->path, "/", sizeof(out->path));
    if (!url || !url[0]) return false;

    const char *p = strstr(url, "://");
    if (p) {
        size_t slen = (size_t)(p - url);
        if (slen >= sizeof(out->scheme)) slen = sizeof(out->scheme) - 1;
        memcpy(out->scheme, url, slen);
        p += 3;
    } else {
        omni_strlcpy(out->scheme, "rtsp", sizeof(out->scheme));
        p = url;
    }

    const char *slash = strchr(p, '/');
    const char *authority_end = slash ? slash : (p + strlen(p));
    if (slash) omni_strlcpy(out->path, slash, sizeof(out->path));

    const char *at = NULL;
    for (const char *q = p; q < authority_end; q++) if (*q == '@') at = q;
    const char *host_start = p;
    if (at) {
        const char *colon = NULL;
        for (const char *q = p; q < at; q++) if (*q == ':') { colon = q; break; }
        if (colon) {
            size_t ulen = (size_t)(colon - p);
            if (ulen >= sizeof(out->user)) ulen = sizeof(out->user) - 1;
            memcpy(out->user, p, ulen);
            size_t plen = (size_t)(at - colon - 1);
            if (plen >= sizeof(out->pass)) plen = sizeof(out->pass) - 1;
            memcpy(out->pass, colon + 1, plen);
        } else {
            size_t ulen = (size_t)(at - p);
            if (ulen >= sizeof(out->user)) ulen = sizeof(out->user) - 1;
            memcpy(out->user, p, ulen);
        }
        host_start = at + 1;
    }

    const char *port_colon = NULL;
    for (const char *q = host_start; q < authority_end; q++) if (*q == ':') port_colon = q;
    if (port_colon) {
        size_t hlen = (size_t)(port_colon - host_start);
        if (hlen >= sizeof(out->host)) hlen = sizeof(out->host) - 1;
        memcpy(out->host, host_start, hlen);
        out->port = atoi(port_colon + 1);
        if (out->port <= 0) out->port = 554;
    } else {
        size_t hlen = (size_t)(authority_end - host_start);
        if (hlen >= sizeof(out->host)) hlen = sizeof(out->host) - 1;
        memcpy(out->host, host_start, hlen);
    }
    return out->host[0] != '\0';
}

static void build_rtsp_auth_header(const char *method, const char *uri,
                                   const char *user, const char *pass,
                                   const char *www_auth,
                                   char *out_hdr, size_t out_cap) {
    out_hdr[0] = '\0';
    if (!user || !user[0]) return;
    const char *dig = www_auth ? omni_strcasestr(www_auth, "Digest") : NULL;
    if (dig) {
        char realm[128] = {0}, nonce[128] = {0}, opaque[128] = {0}, qop[64] = {0};
        const char *r = omni_strcasestr(dig, "realm=\"");
        if (r) { r += 7; const char *e = strchr(r, '\"'); if (e && (size_t)(e - r) < sizeof(realm)) memcpy(realm, r, (size_t)(e - r)); }
        const char *n = omni_strcasestr(dig, "nonce=\"");
        if (n) { n += 7; const char *e = strchr(n, '\"'); if (e && (size_t)(e - n) < sizeof(nonce)) memcpy(nonce, n, (size_t)(e - n)); }
        const char *op = omni_strcasestr(dig, "opaque=\"");
        if (op) { op += 8; const char *e = strchr(op, '\"'); if (e && (size_t)(e - op) < sizeof(opaque)) memcpy(opaque, op, (size_t)(e - op)); }
        const char *qp = omni_strcasestr(dig, "qop=\"");
        if (qp) { qp += 5; const char *e = strchr(qp, '\"'); if (e && (size_t)(e - qp) < sizeof(qop)) memcpy(qop, qp, (size_t)(e - qp)); }

        char a1_in[384], a2_in[384], resp_in[512], ha1[33], ha2[33], resp[33];
        snprintf(a1_in, sizeof(a1_in), "%s:%s:%s", user, realm, pass ? pass : "");
        omni_md5_hex((const uint8_t *)a1_in, strlen(a1_in), ha1);
        snprintf(a2_in, sizeof(a2_in), "%s:%s", method, uri);
        omni_md5_hex((const uint8_t *)a2_in, strlen(a2_in), ha2);

        bool use_qop_auth = (qop[0] && omni_strcasestr(qop, "auth") != NULL);
        char op_part[160] = {0};
        if (opaque[0]) snprintf(op_part, sizeof(op_part), ", opaque=\"%s\"", opaque);

        if (use_qop_auth) {
            const char *nc = "00000001";
            const char *cnonce = "0a4f113b";
            snprintf(resp_in, sizeof(resp_in), "%s:%s:%s:%s:auth:%s", ha1, nonce, nc, cnonce, ha2);
            omni_md5_hex((const uint8_t *)resp_in, strlen(resp_in), resp);
            snprintf(out_hdr, out_cap,
                     "Authorization: Digest username=\"%s\", realm=\"%s\", nonce=\"%s\", uri=\"%s\", qop=auth, nc=%s, cnonce=\"%s\", response=\"%s\"%s\r\n",
                     user, realm, nonce, uri, nc, cnonce, resp, op_part);
        } else {
            snprintf(resp_in, sizeof(resp_in), "%s:%s:%s", ha1, nonce, ha2);
            omni_md5_hex((const uint8_t *)resp_in, strlen(resp_in), resp);
            snprintf(out_hdr, out_cap,
                     "Authorization: Digest username=\"%s\", realm=\"%s\", nonce=\"%s\", uri=\"%s\", response=\"%s\"%s\r\n",
                     user, realm, nonce, uri, resp, op_part);
        }
    } else {
        char raw[260], b64[400];
        snprintf(raw, sizeof(raw), "%s:%s", user, pass ? pass : "");
        omni_base64_encode((const uint8_t *)raw, strlen(raw), b64, sizeof(b64));
        snprintf(out_hdr, out_cap, "Authorization: Basic %s\r\n", b64);
    }
}

static int rtsp_exchange(omni_socket_t s, const char *req,
                         char *hdr_buf, size_t hdr_cap,
                         char *body_buf, size_t body_cap) {
    if (omni_socket_send_all(s, req, strlen(req)) < 0) return -1;
    hdr_buf[0] = '\0';
    if (body_buf && body_cap > 0) body_buf[0] = '\0';

    char line[512];
    int status = -1, content_len = 0;
    size_t hpos = 0;
    while (omni_socket_recv_line(s, line, sizeof(line)) >= 0) {
        if (line[0] == '\0') break;
        if (status < 0 && strncmp(line, "RTSP/", 5) == 0) {
            const char *sp = strchr(line, ' ');
            if (sp) status = atoi(sp + 1);
        }
        if (omni_strncasecmp(line, "Content-Length:", 15) == 0) content_len = atoi(line + 15);
        size_t ll = strlen(line);
        if (hpos + ll + 2 < hdr_cap) {
            memcpy(hdr_buf + hpos, line, ll);
            hpos += ll;
            hdr_buf[hpos++] = '\n';
            hdr_buf[hpos] = '\0';
        }
    }
    if (content_len > 0) {
        size_t rem = (size_t)content_len;
        if (body_buf && body_cap > 1) {
            size_t to_read = rem < (body_cap - 1) ? rem : (body_cap - 1);
            if (omni_socket_recv_exact(s, body_buf, to_read) > 0) body_buf[to_read] = '\0';
            rem -= to_read;
        }
        /* Always drain any remaining Content-Length bytes so the next RTSP response stays aligned */
        uint8_t drain[512];
        while (rem > 0) {
            size_t chunk = rem < sizeof(drain) ? rem : sizeof(drain);
            if (omni_socket_recv_exact(s, drain, chunk) <= 0) break;
            rem -= chunk;
        }
    }
    return status;
}

static bool extract_header_value(const char *headers, const char *name, char *out, size_t out_cap) {
    size_t nlen = strlen(name);
    const char *p = headers;
    bool found = false;
    while (*p) {
        const char *eol = strchr(p, '\n');
        size_t llen = eol ? (size_t)(eol - p) : strlen(p);
        if (llen > nlen && omni_strncasecmp(p, name, nlen) == 0 && p[nlen] == ':') {
            const char *v = p + nlen + 1;
            while (*v == ' ' || *v == '\t') v++;
            size_t vlen = (size_t)((p + llen) - v);
            if (vlen >= out_cap) vlen = out_cap - 1;
            /* When multiple WWW-Authenticate headers exist (Basic + Digest), prefer Digest */
            if (!found || (omni_strcasecmp(name, "WWW-Authenticate") == 0 && omni_strcasestr(v, "Digest") != NULL)) {
                memcpy(out, v, vlen);
                out[vlen] = '\0';
                found = true;
                if (omni_strcasecmp(name, "WWW-Authenticate") != 0 || omni_strcasestr(out, "Digest") != NULL) {
                    return true;
                }
            }
        }
        if (!eol) break;
        p = eol + 1;
    }
    return found;
}

static void parse_sdp_info(const char *sdp, RtspCameraStream *st, char *track_ctrl, size_t ctrl_cap) {
    omni_strlcpy(track_ctrl, "track1", ctrl_cap);
    bool in_video = false;
    const char *p = sdp;
    while (*p) {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        char line[512];
        if (len >= sizeof(line)) len = sizeof(line) - 1;
        memcpy(line, p, len); line[len] = '\0';
        while (len > 0 && (line[len-1] == '\r' || line[len-1] == '\n')) line[--len] = '\0';

        if (strncmp(line, "m=video", 7) == 0) in_video = true;
        else if (strncmp(line, "m=", 2) == 0) in_video = false;

        if (in_video) {
            if (strncmp(line, "a=control:", 10) == 0) omni_strlcpy(track_ctrl, line + 10, ctrl_cap);
            if (omni_strcasestr(line, "H264")) {
                omni_mutex_lock(&st->lock);
                omni_strlcpy(st->telemetry.codec, "H.264", sizeof(st->telemetry.codec));
                omni_mutex_unlock(&st->lock);
            } else if (omni_strcasestr(line, "H265") || omni_strcasestr(line, "HEVC")) {
                omni_mutex_lock(&st->lock);
                st->is_hevc = true;
                omni_strlcpy(st->telemetry.codec, "H.265", sizeof(st->telemetry.codec));
                omni_mutex_unlock(&st->lock);
            }
            /* HEVC SDP parameter sets: sprop-vps=, sprop-sps=, sprop-pps= */
            const char *sv = omni_strcasestr(line, "sprop-vps=");
            if (sv) {
                sv += 10; const char *e = strpbrk(sv, "; \r\n"); char b64[256] = {0};
                size_t l = e ? (size_t)(e - sv) : strlen(sv); if (l < sizeof(b64)) memcpy(b64, sv, l);
                omni_mutex_lock(&st->lock); st->vps_len = omni_base64_decode(b64, st->vps, sizeof(st->vps)); omni_mutex_unlock(&st->lock);
            }
            const char *ss = omni_strcasestr(line, "sprop-sps=");
            if (ss) {
                ss += 10; const char *e = strpbrk(ss, "; \r\n"); char b64[256] = {0};
                size_t l = e ? (size_t)(e - ss) : strlen(ss); if (l < sizeof(b64)) memcpy(b64, ss, l);
                omni_mutex_lock(&st->lock); st->sps_len = omni_base64_decode(b64, st->sps, sizeof(st->sps)); omni_mutex_unlock(&st->lock);
            }
            const char *sp2 = omni_strcasestr(line, "sprop-pps=");
            if (sp2) {
                sp2 += 10; const char *e = strpbrk(sp2, "; \r\n"); char b64[256] = {0};
                size_t l = e ? (size_t)(e - sp2) : strlen(sp2); if (l < sizeof(b64)) memcpy(b64, sp2, l);
                omni_mutex_lock(&st->lock); st->pps_len = omni_base64_decode(b64, st->pps, sizeof(st->pps)); omni_mutex_unlock(&st->lock);
            }
            if (strncmp(line, "a=framesize:", 12) == 0) {
                const char *sp = strchr(line + 12, ' ');
                if (sp) {
                    int w = 0, h = 0;
                    if (sscanf(sp + 1, "%d-%d", &w, &h) == 2 && w > 0 && h > 0) {
                        omni_mutex_lock(&st->lock);
                        snprintf(st->telemetry.resolution, sizeof(st->telemetry.resolution), "%dx%d", w, h);
                        omni_mutex_unlock(&st->lock);
                    }
                }
            }
            const char *sprop = omni_strcasestr(line, "sprop-parameter-sets=");
            if (sprop) {
                sprop += 21;
                char sps_b64[256] = {0}, pps_b64[256] = {0};
                const char *comma = strchr(sprop, ',');
                const char *semi = strchr(sprop, ';');
                if (comma && (!semi || comma < semi)) {
                    size_t sl = (size_t)(comma - sprop);
                    if (sl < sizeof(sps_b64)) memcpy(sps_b64, sprop, sl);
                    const char *ps = comma + 1;
                    size_t pl = semi ? (size_t)(semi - ps) : strlen(ps);
                    if (pl < sizeof(pps_b64)) memcpy(pps_b64, ps, pl);
                    omni_mutex_lock(&st->lock);
                    st->sps_len = omni_base64_decode(sps_b64, st->sps, sizeof(st->sps));
                    st->pps_len = omni_base64_decode(pps_b64, st->pps, sizeof(st->pps));
                    omni_mutex_unlock(&st->lock);
                }
            }
        }
        if (!eol) break;
        p = eol + 1;
    }
}

static void on_frame_decoded(const uint8_t *rgb64, const uint8_t *jpg, size_t jlen,
                             int w, int h, void *ud) {
    RtspCameraStream *st = (RtspCameraStream *)ud;
    omni_mutex_lock(&st->lock);
    snprintf(st->telemetry.resolution, sizeof(st->telemetry.resolution), "%dx%d", w, h);
    if (jpg && jlen > 0) {
        free(st->last_jpeg);
        st->last_jpeg = (uint8_t *)malloc(jlen);
        if (st->last_jpeg) {
            memcpy(st->last_jpeg, jpg, jlen);
            st->last_jpeg_len = jlen;
            st->last_jpeg_ms = omni_now_ms();
        }
    }
    rtsp_decoded_cb cb = st->on_decoded;
    void *cb_ud = st->on_decoded_ud;
    omni_mutex_unlock(&st->lock);

    if (cb) cb(st->camera.id, rgb64, jpg, jlen, cb_ud);
}

static void emit_nalu(RtspCameraStream *st, const uint8_t *nalu, size_t len,
                      int64_t pts_ms, uint32_t rtp_ts, bool has_rtp_ts) {
    if (len == 0) return;
    bool is_vcl = false, is_key = false;
    if (st->is_hevc) {
        uint8_t htype = (uint8_t)((nalu[0] >> 1) & 0x3F);
        if (htype == 32 && len <= sizeof(st->vps)) {
            omni_mutex_lock(&st->lock); memcpy(st->vps, nalu, len); st->vps_len = len; omni_mutex_unlock(&st->lock);
        } else if (htype == 33 && len <= sizeof(st->sps)) {
            omni_mutex_lock(&st->lock); memcpy(st->sps, nalu, len); st->sps_len = len; omni_mutex_unlock(&st->lock);
        } else if (htype == 34 && len <= sizeof(st->pps)) {
            omni_mutex_lock(&st->lock); memcpy(st->pps, nalu, len); st->pps_len = len; omni_mutex_unlock(&st->lock);
        } else if (htype <= 21) {
            is_vcl = true;
            is_key = (htype >= 16 && htype <= 21);
        }
    } else {
        uint8_t ntype = nalu[0] & 0x1F;
        if (ntype == 7 && len <= sizeof(st->sps)) {
            omni_mutex_lock(&st->lock); memcpy(st->sps, nalu, len); st->sps_len = len; omni_mutex_unlock(&st->lock);
        } else if (ntype == 8 && len <= sizeof(st->pps)) {
            omni_mutex_lock(&st->lock); memcpy(st->pps, nalu, len); st->pps_len = len; omni_mutex_unlock(&st->lock);
        } else if (ntype == 1 || ntype == 5) {
            is_vcl = true;
            is_key = (ntype == 5);
        }
    }

    if (is_vcl) {
        /* Build live single-frame fMP4 media segment using exact 90kHz RTP timestamp.
         * Handle multi-slice frames (d == 0 -> 1 tick instead of 40ms slow-motion!) */
        omni_mutex_lock(&st->lock);
        uint32_t dur_ts = st->last_good_dur_ts ? st->last_good_dur_ts : 3000;
        if (has_rtp_ts && st->has_last_rtp_ts) {
            uint32_t d = rtp_ts - st->last_rtp_ts; /* unsigned wrap-safe delta */
            if (d == 0) {
                dur_ts = 1; /* Additional slice of the same video frame */
            } else if (d >= 450 && d <= 180000) {
                dur_ts = d;
                st->last_good_dur_ts = d;
            }
        } else if (st->last_fmp4_pts_ms > 0 && pts_ms > st->last_fmp4_pts_ms) {
            int64_t d = pts_ms - st->last_fmp4_pts_ms;
            if (d > 5 && d < 2000) { dur_ts = (uint32_t)(d * 90); st->last_good_dur_ts = dur_ts; }
        }
        if (has_rtp_ts) { st->last_rtp_ts = rtp_ts; st->has_last_rtp_ts = true; }
        st->last_fmp4_pts_ms = pts_ms;

        uint32_t next_seq = st->fmp4_seq + 1;
        uint64_t bdt = st->fmp4_base_ts;
        st->fmp4_base_ts += dur_ts;
        omni_mutex_unlock(&st->lock);

        /* Build fMP4 + pre-frame RFC 6455 WebSocket header into reusable staging buffer outside lock (0 malloc/frame!) */
        size_t flen = 0;
        if (fmp4_build_media_segment_into(next_seq, bdt, nalu, len, dur_ts, is_key,
                                          &st->fmp4_stage_buf, &st->fmp4_stage_cap,
                                          OMNI_FMP4_WS_HEADROOM, &flen)) {
            size_t hlen = (flen < 126) ? 2 : (flen < 65536 ? 4 : 10);
            size_t ws_off = OMNI_FMP4_WS_HEADROOM - hlen;
            uint8_t *wp = st->fmp4_stage_buf + ws_off;
            wp[0] = 0x82; /* FIN + Binary opcode */
            if (hlen == 2) {
                wp[1] = (uint8_t)flen;
            } else if (hlen == 4) {
                wp[1] = 126;
                wp[2] = (uint8_t)(flen >> 8);
                wp[3] = (uint8_t)(flen & 0xFF);
            } else {
                wp[1] = 127;
                for (int i = 0; i < 8; i++) wp[2 + i] = (uint8_t)((uint64_t)flen >> ((7 - i) * 8));
            }

            /* ~20ns critical section: pointer-swap staging buffer into ring slot so buffers recycle forever */
            omni_mutex_lock(&st->lock);
            Fmp4RingSlot *slot = &st->fmp4_ring[next_seq % OMNI_FMP4_RING_CAP];
            uint8_t *old_buf = slot->data;
            size_t old_cap = slot->cap;
            slot->data = st->fmp4_stage_buf;
            slot->cap = st->fmp4_stage_cap;
            slot->len = flen;
            slot->ws_off = ws_off;
            slot->ws_len = hlen + flen;
            slot->seq = next_seq;
            slot->is_keyframe = is_key;
            st->fmp4_stage_buf = old_buf;
            st->fmp4_stage_cap = old_cap;
            st->fmp4_seq = next_seq;
            omni_cond_broadcast(&st->fmp4_cond);
            omni_mutex_unlock(&st->lock);
        }
    }

    /* Demand-driven decode (SPS/PPS/VPS/Keyframes ONLY -> skips 95% of P-frames before malloc/avcodec!) */
    if (st->decoder && (!is_vcl || is_key)) {
        bool need_jpeg = (omni_monotonic_ms() - st->jpeg_demand_ms) < 5000;
        if (st->camera.is_motion_detection_enabled || need_jpeg) {
            media_decoder_feed_nalu(st->decoder, nalu, len, need_jpeg, on_frame_decoded, st);
        }
    }
    if (st->on_nalu) {
        st->on_nalu(st->camera.id, nalu, len, pts_ms, st->on_nalu_ud);
    }
}

static void process_rtp_packet(RtspCameraStream *st, const uint8_t *pkt, size_t plen,
                               uint8_t *fu_buf, size_t *fu_len, bool *fu_active,
                               int *frames_in_sec) {
    if (plen <= 12) return;
    /* Strip RFC 3550 RTP padding bytes if P-bit is set (prevents corrupted trailing NALU bytes in MSE) */
    if (pkt[0] & 0x20) {
        uint8_t pad = pkt[plen - 1];
        if (pad == 0 || (size_t)pad + 12 >= plen) return;
        plen -= pad;
    }
    uint32_t rtp_ts = ((uint32_t)pkt[4] << 24) | ((uint32_t)pkt[5] << 16) |
                      ((uint32_t)pkt[6] << 8)  | (uint32_t)pkt[7];
    size_t hdr_len = 12 + (size_t)(pkt[0] & 0x0F) * 4;
    if (pkt[0] & 0x10) {
        if (hdr_len + 4 <= plen) {
            uint16_t ext_words = (uint16_t)((pkt[hdr_len+2] << 8) | pkt[hdr_len+3]);
            hdr_len += 4 + (size_t)ext_words * 4;
        }
    }
    if (hdr_len >= plen) return;
    const uint8_t *pay = pkt + hdr_len;
    size_t pay_len = plen - hdr_len;
    int64_t now_ms = omni_now_ms();

    if (st->is_hevc) {
        /* RFC 7798 HEVC RTP depacketizer */
        if (pay_len < 2) return;
        uint8_t htype = (uint8_t)((pay[0] >> 1) & 0x3F);
        if (htype <= 47) {
            emit_nalu(st, pay, pay_len, now_ms, rtp_ts, true);
            (*frames_in_sec)++;
        } else if (htype == 48) { /* Aggregation Packet (AP) */
            size_t off = 2;
            while (off + 2 <= pay_len) {
                uint16_t sz = (uint16_t)((pay[off] << 8) | pay[off + 1]);
                off += 2;
                if (off + sz > pay_len) break;
                emit_nalu(st, pay + off, sz, now_ms, rtp_ts, true);
                off += sz;
            }
            (*frames_in_sec)++;
        } else if (htype == 49 && pay_len >= 3 && fu_buf) { /* Fragmentation Unit (FU) */
            uint8_t fu_hdr = pay[2];
            bool start = (fu_hdr & 0x80) != 0;
            bool end = (fu_hdr & 0x40) != 0;
            uint8_t fu_type = fu_hdr & 0x3F;
            if (start) {
                *fu_len = 0;
                fu_buf[(*fu_len)++] = (uint8_t)((pay[0] & 0x81) | (fu_type << 1));
                fu_buf[(*fu_len)++] = pay[1];
                *fu_active = true;
            }
            if (*fu_active && *fu_len + (pay_len - 3) < 1024 * 1024) {
                memcpy(fu_buf + *fu_len, pay + 3, pay_len - 3);
                *fu_len += (pay_len - 3);
                if (end) {
                    emit_nalu(st, fu_buf, *fu_len, now_ms, rtp_ts, true);
                    *fu_active = false;
                    (*frames_in_sec)++;
                }
            }
        }
        return;
    }

    uint8_t ntype = pay[0] & 0x1F;
    if (ntype >= 1 && ntype <= 23) {
        emit_nalu(st, pay, pay_len, now_ms, rtp_ts, true);
        (*frames_in_sec)++;
    } else if (ntype == 24) {
        size_t off = 1;
        while (off + 2 <= pay_len) {
            uint16_t sz = (uint16_t)((pay[off] << 8) | pay[off + 1]);
            off += 2;
            if (off + sz > pay_len) break;
            emit_nalu(st, pay + off, sz, now_ms, rtp_ts, true);
            off += sz;
        }
        (*frames_in_sec)++;
    } else if (ntype == 28 && pay_len >= 2 && fu_buf) {
        uint8_t fu_ind = pay[0];
        uint8_t fu_hdr = pay[1];
        bool start = (fu_hdr & 0x80) != 0;
        bool end = (fu_hdr & 0x40) != 0;
        if (start) {
            *fu_len = 0;
            fu_buf[(*fu_len)++] = (uint8_t)((fu_ind & 0xE0) | (fu_hdr & 0x1F));
            *fu_active = true;
        }
        if (*fu_active && *fu_len + (pay_len - 2) < 1024 * 1024) {
            memcpy(fu_buf + *fu_len, pay + 2, pay_len - 2);
            *fu_len += (pay_len - 2);
            if (end) {
                emit_nalu(st, fu_buf, *fu_len, now_ms, rtp_ts, true);
                *fu_active = false;
                (*frames_in_sec)++;
            }
        }
    }
}

/* 64KB userspace buffered TCP reader: eliminates 1-byte recv() syscall overhead on RTSP streams */
typedef struct {
    omni_socket_t sock;
    uint8_t *buf;
    size_t cap;
    size_t pos;
    size_t len;
} RtspTcpBuf;

static int tcpbuf_fill(RtspTcpBuf *tb) {
    if (tb->pos < tb->len) return (int)(tb->len - tb->pos);
    tb->pos = 0; tb->len = 0;
    int n = (int)recv(tb->sock, (char *)tb->buf, (int)tb->cap, 0);
    if (n <= 0) return -1;
    tb->len = (size_t)n;
    return n;
}

static int tcpbuf_getc(RtspTcpBuf *tb) {
    if (tb->pos >= tb->len && tcpbuf_fill(tb) <= 0) return -1;
    return tb->buf[tb->pos++];
}

static bool tcpbuf_read_exact(RtspTcpBuf *tb, uint8_t *dst, size_t n) {
    size_t got = 0;
    while (got < n) {
        size_t avail = tb->len - tb->pos;
        if (avail == 0) {
            if (n - got >= tb->cap / 2) {
                int r = (int)recv(tb->sock, (char *)(dst + got), (int)(n - got), 0);
                if (r <= 0) return false;
                got += (size_t)r;
                continue;
            }
            if (tcpbuf_fill(tb) <= 0) return false;
            avail = tb->len - tb->pos;
        }
        size_t take = (n - got < avail) ? (n - got) : avail;
        memcpy(dst + got, tb->buf + tb->pos, take);
        tb->pos += take;
        got += take;
    }
    return true;
}

static omni_socket_t bind_udp_rtp_pair(int *out_rtp_port, omni_socket_t *out_rtcp) {
    *out_rtcp = OMNI_INVALID_SOCKET;
    for (int port = 40000; port < 42000; port += 2) {
        omni_socket_t s1 = socket(AF_INET, SOCK_DGRAM, 0);
        omni_socket_t s2 = socket(AF_INET, SOCK_DGRAM, 0);
        if (s1 == OMNI_INVALID_SOCKET || s2 == OMNI_INVALID_SOCKET) {
            omni_socket_close(s1); omni_socket_close(s2);
            continue;
        }
        struct sockaddr_in a1, a2;
        memset(&a1, 0, sizeof(a1)); memset(&a2, 0, sizeof(a2));
        a1.sin_family = AF_INET; a1.sin_addr.s_addr = INADDR_ANY; a1.sin_port = htons((uint16_t)port);
        a2.sin_family = AF_INET; a2.sin_addr.s_addr = INADDR_ANY; a2.sin_port = htons((uint16_t)(port + 1));
        if (bind(s1, (struct sockaddr *)&a1, sizeof(a1)) == 0 &&
            bind(s2, (struct sockaddr *)&a2, sizeof(a2)) == 0) {
            omni_socket_set_timeout(s1, 3000, 3000);
            *out_rtp_port = port;
            *out_rtcp = s2;
            return s1;
        }
        omni_socket_close(s1);
        omni_socket_close(s2);
    }
    return OMNI_INVALID_SOCKET;
}

static void rtsp_interrupt_sockets_locked(RtspCameraStream *st) {
#ifdef _WIN32
    if (st->active_sock != OMNI_INVALID_SOCKET) shutdown(st->active_sock, SD_BOTH);
    if (st->active_udp_sock != OMNI_INVALID_SOCKET) shutdown(st->active_udp_sock, SD_BOTH);
#else
    if (st->active_sock != OMNI_INVALID_SOCKET) shutdown(st->active_sock, SHUT_RDWR);
    if (st->active_udp_sock != OMNI_INVALID_SOCKET) shutdown(st->active_udp_sock, SHUT_RDWR);
#endif
    omni_cond_broadcast(&st->fmp4_cond);
}

static void rtsp_sleep_cancelable(RtspCameraStream *st, int ms) {
    omni_mutex_lock(&st->lock);
    if (st->running) omni_cond_timedwait(&st->fmp4_cond, &st->lock, ms);
    omni_mutex_unlock(&st->lock);
}

static void *rtsp_stream_worker(void *arg) {
    RtspCameraStream *st = (RtspCameraStream *)arg;
    uint8_t *fu_buf = (uint8_t *)malloc(1024 * 1024); /* 1 MB FU reassembly buffer for 4K/8MP keyframes */
    char *sdp = (char *)malloc(8192);
    size_t fu_len = 0;
    bool fu_active = false;
    st->decoder = media_decoder_create(false);

    while (st->running && sdp) {
        RtspParsedUrl u;
        if (!rtsp_parse_url(st->camera.rtsp_url, &u)) {
            omni_mutex_lock(&st->lock);
            st->telemetry.has_error = true;
            omni_strlcpy(st->telemetry.error_message, "Invalid RTSP URL", sizeof(st->telemetry.error_message));
            omni_mutex_unlock(&st->lock);
            rtsp_sleep_cancelable(st, 3000);
            continue;
        }
        const char *user = st->camera.username[0] ? st->camera.username : u.user;
        const char *pass = st->camera.password[0] ? st->camera.password : u.pass;

        omni_mutex_lock(&st->lock);
        st->telemetry.is_reconnecting = true;
        st->telemetry.is_live = false;
        omni_mutex_unlock(&st->lock);

        omni_socket_t sock = omni_tcp_connect_cancelable(u.host, u.port, 3500, &st->running);
        if (sock == OMNI_INVALID_SOCKET) {
            omni_mutex_lock(&st->lock);
            st->telemetry.has_error = true;
            omni_strlcpy(st->telemetry.error_message, "Connection failed", sizeof(st->telemetry.error_message));
            omni_mutex_unlock(&st->lock);
            omni_log("RTSP", "%s: Connection failed (%s:%d)", st->camera.name, u.host, u.port);
            rtsp_sleep_cancelable(st, 3000);
            continue;
        }
        omni_mutex_lock(&st->lock);
        st->active_sock = sock;
        omni_mutex_unlock(&st->lock);
        if (!st->running) {
            omni_mutex_lock(&st->lock); st->active_sock = OMNI_INVALID_SOCKET; omni_mutex_unlock(&st->lock);
            omni_socket_close(sock);
            break;
        }

        char clean_uri[600];
        snprintf(clean_uri, sizeof(clean_uri), "rtsp://%s:%d%s", u.host, u.port, u.path);
        char req[1024], hdrs[2048], www_auth[512] = {0}, auth_hdr[512] = {0};
        int cseq = 1;

        snprintf(req, sizeof(req),
                 "DESCRIBE %s RTSP/1.0\r\nCSeq: %d\r\nAccept: application/sdp\r\nUser-Agent: OmniView-C/1.4\r\n\r\n",
                 clean_uri, cseq++);
        int status = rtsp_exchange(sock, req, hdrs, sizeof(hdrs), sdp, 8192);
        if (status == 401 && user[0]) {
            extract_header_value(hdrs, "WWW-Authenticate", www_auth, sizeof(www_auth));
            build_rtsp_auth_header("DESCRIBE", clean_uri, user, pass, www_auth, auth_hdr, sizeof(auth_hdr));
            snprintf(req, sizeof(req),
                     "DESCRIBE %s RTSP/1.0\r\nCSeq: %d\r\nAccept: application/sdp\r\n%sUser-Agent: OmniView-C/1.4\r\n\r\n",
                     clean_uri, cseq++, auth_hdr);
            status = rtsp_exchange(sock, req, hdrs, sizeof(hdrs), sdp, 8192);
        }

        if (status != 200) {
            omni_mutex_lock(&st->lock);
            st->active_sock = OMNI_INVALID_SOCKET;
            st->telemetry.has_error = true;
            if (status == 401) omni_strlcpy(st->telemetry.error_message, "Auth failed (401)", sizeof(st->telemetry.error_message));
            else snprintf(st->telemetry.error_message, sizeof(st->telemetry.error_message), "DESCRIBE failed (%d)", status);
            omni_mutex_unlock(&st->lock);
            omni_log("RTSP", "%s: %s", st->camera.name, status == 401 ? "Auth failed (401)" : "DESCRIBE failed");
            omni_socket_close(sock);
            rtsp_sleep_cancelable(st, 3000);
            continue;
        }

        char content_base[600] = {0};
        if (extract_header_value(hdrs, "Content-Base", content_base, sizeof(content_base))) {
            size_t cbl = strlen(content_base);
            while (cbl > 0 && (content_base[cbl - 1] == '/' || content_base[cbl - 1] == ' ' || content_base[cbl - 1] == '\r')) {
                content_base[--cbl] = '\0';
            }
        }
        const char *base_uri = content_base[0] ? content_base : clean_uri;

        char track_ctrl[256];
        parse_sdp_info(sdp, st, track_ctrl, sizeof(track_ctrl));
        /* Trim trailing whitespace from track_ctrl */
        size_t tcl = strlen(track_ctrl);
        while (tcl > 0 && (track_ctrl[tcl - 1] == ' ' || track_ctrl[tcl - 1] == '\r' || track_ctrl[tcl - 1] == '\n')) {
            track_ctrl[--tcl] = '\0';
        }
        if (st->is_hevc) {
            media_decoder_destroy(st->decoder);
            st->decoder = media_decoder_create(true);
        }

        char setup_uri[768];
        if (!track_ctrl[0] || strcmp(track_ctrl, "*") == 0) {
            omni_strlcpy(setup_uri, base_uri, sizeof(setup_uri));
        } else if (strncmp(track_ctrl, "rtsp://", 7) == 0) {
            omni_strlcpy(setup_uri, track_ctrl, sizeof(setup_uri));
        } else if (track_ctrl[0] == '/') {
            snprintf(setup_uri, sizeof(setup_uri), "rtsp://%s:%d%s", u.host, u.port, track_ctrl);
        } else {
            snprintf(setup_uri, sizeof(setup_uri), "%s/%s", base_uri, track_ctrl);
        }

        bool use_udp = (st->camera.transport == RTSP_TRANSPORT_UDP);
        omni_socket_t udp_rtp = OMNI_INVALID_SOCKET, udp_rtcp = OMNI_INVALID_SOCKET;
        int udp_port = 0;
        uint8_t rtp_channel = 0;

        /* SETUP: try TCP interleaved first unless UDP explicitly requested; AUTO falls back to UDP */
        if (!use_udp) {
            build_rtsp_auth_header("SETUP", setup_uri, user, pass, www_auth, auth_hdr, sizeof(auth_hdr));
            snprintf(req, sizeof(req),
                     "SETUP %s RTSP/1.0\r\nCSeq: %d\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n%sUser-Agent: OmniView-C/1.4\r\n\r\n",
                     setup_uri, cseq++, auth_hdr);
            status = rtsp_exchange(sock, req, hdrs, sizeof(hdrs), NULL, 0);
            if (status == 401 && user[0]) {
                extract_header_value(hdrs, "WWW-Authenticate", www_auth, sizeof(www_auth));
                build_rtsp_auth_header("SETUP", setup_uri, user, pass, www_auth, auth_hdr, sizeof(auth_hdr));
                snprintf(req, sizeof(req),
                         "SETUP %s RTSP/1.0\r\nCSeq: %d\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n%sUser-Agent: OmniView-C/1.4\r\n\r\n",
                         setup_uri, cseq++, auth_hdr);
                status = rtsp_exchange(sock, req, hdrs, sizeof(hdrs), NULL, 0);
            }
            if (status == 200) {
                char tr_hdr[256] = {0};
                if (extract_header_value(hdrs, "Transport", tr_hdr, sizeof(tr_hdr))) {
                    const char *il = omni_strcasestr(tr_hdr, "interleaved=");
                    if (il) rtp_channel = (uint8_t)atoi(il + 12);
                }
            } else if (st->camera.transport == RTSP_TRANSPORT_AUTO) {
                use_udp = true;
            }
        }
        if (use_udp) {
            udp_rtp = bind_udp_rtp_pair(&udp_port, &udp_rtcp);
            if (udp_rtp != OMNI_INVALID_SOCKET) {
                omni_mutex_lock(&st->lock);
                st->active_udp_sock = udp_rtp;
                st->active_rtcp_sock = udp_rtcp;
                omni_mutex_unlock(&st->lock);
                build_rtsp_auth_header("SETUP", setup_uri, user, pass, www_auth, auth_hdr, sizeof(auth_hdr));
                snprintf(req, sizeof(req),
                         "SETUP %s RTSP/1.0\r\nCSeq: %d\r\nTransport: RTP/AVP;unicast;client_port=%d-%d\r\n%sUser-Agent: OmniView-C/1.4\r\n\r\n",
                         setup_uri, cseq++, udp_port, udp_port + 1, auth_hdr);
                status = rtsp_exchange(sock, req, hdrs, sizeof(hdrs), NULL, 0);
                if (status == 401 && user[0]) {
                    extract_header_value(hdrs, "WWW-Authenticate", www_auth, sizeof(www_auth));
                    build_rtsp_auth_header("SETUP", setup_uri, user, pass, www_auth, auth_hdr, sizeof(auth_hdr));
                    snprintf(req, sizeof(req),
                             "SETUP %s RTSP/1.0\r\nCSeq: %d\r\nTransport: RTP/AVP;unicast;client_port=%d-%d\r\n%sUser-Agent: OmniView-C/1.4\r\n\r\n",
                             setup_uri, cseq++, udp_port, udp_port + 1, auth_hdr);
                    status = rtsp_exchange(sock, req, hdrs, sizeof(hdrs), NULL, 0);
                }
            } else {
                status = -1;
            }
        }

        if (status != 200) {
            omni_mutex_lock(&st->lock);
            st->active_sock = OMNI_INVALID_SOCKET;
            st->active_udp_sock = OMNI_INVALID_SOCKET;
            st->active_rtcp_sock = OMNI_INVALID_SOCKET;
            st->telemetry.has_error = true;
            snprintf(st->telemetry.error_message, sizeof(st->telemetry.error_message), "SETUP failed (%d)", status);
            omni_mutex_unlock(&st->lock);
            omni_log("RTSP", "%s: SETUP failed (%d)", st->camera.name, status);
            omni_socket_close(udp_rtp); omni_socket_close(udp_rtcp);
            omni_socket_close(sock);
            rtsp_sleep_cancelable(st, 3000);
            continue;
        }

        char session_id[128] = {0};
        extract_header_value(hdrs, "Session", session_id, sizeof(session_id));
        char *semi = strchr(session_id, ';');
        if (semi) *semi = '\0';

        build_rtsp_auth_header("PLAY", base_uri, user, pass, www_auth, auth_hdr, sizeof(auth_hdr));
        snprintf(req, sizeof(req),
                 "PLAY %s RTSP/1.0\r\nCSeq: %d\r\nSession: %s\r\nRange: npt=0.000-\r\n%sUser-Agent: OmniView-C/1.4\r\n\r\n",
                 base_uri, cseq++, session_id, auth_hdr);
        status = rtsp_exchange(sock, req, hdrs, sizeof(hdrs), NULL, 0);
        if (status == 401 && user[0]) {
            extract_header_value(hdrs, "WWW-Authenticate", www_auth, sizeof(www_auth));
            build_rtsp_auth_header("PLAY", base_uri, user, pass, www_auth, auth_hdr, sizeof(auth_hdr));
            snprintf(req, sizeof(req),
                     "PLAY %s RTSP/1.0\r\nCSeq: %d\r\nSession: %s\r\nRange: npt=0.000-\r\n%sUser-Agent: OmniView-C/1.4\r\n\r\n",
                     base_uri, cseq++, session_id, auth_hdr);
            status = rtsp_exchange(sock, req, hdrs, sizeof(hdrs), NULL, 0);
        }
        if (status != 200) {
            omni_mutex_lock(&st->lock);
            st->active_sock = OMNI_INVALID_SOCKET;
            st->active_udp_sock = OMNI_INVALID_SOCKET;
            st->active_rtcp_sock = OMNI_INVALID_SOCKET;
            st->telemetry.has_error = true;
            snprintf(st->telemetry.error_message, sizeof(st->telemetry.error_message), "PLAY failed (%d)", status);
            omni_mutex_unlock(&st->lock);
            omni_log("RTSP", "%s: PLAY failed (%d)", st->camera.name, status);
            omni_socket_close(udp_rtp); omni_socket_close(udp_rtcp);
            omni_socket_close(sock);
            rtsp_sleep_cancelable(st, 3000);
            continue;
        }

        omni_mutex_lock(&st->lock);
        st->telemetry.is_live = true;
        st->telemetry.is_reconnecting = false;
        st->telemetry.has_error = false;
        st->telemetry.error_message[0] = '\0';
        if (!st->telemetry.codec[0]) omni_strlcpy(st->telemetry.codec, "H.264", sizeof(st->telemetry.codec));
        omni_mutex_unlock(&st->lock);
        omni_log("RTSP", "%s: LIVE (%s, %s)", st->camera.name, st->is_hevc ? "H.265" : "H.264", use_udp ? "UDP" : "TCP");

        int64_t stat_start = omni_monotonic_ms(), last_ka = stat_start;
        int frames_in_sec = 0;
        size_t bytes_in_sec = 0;
        uint8_t *pkt = (uint8_t *)malloc(65536);
        uint8_t *rbuf = (uint8_t *)malloc(65536);
        RtspTcpBuf tb = { sock, rbuf, 65536, 0, 0 };

        while (st->running && pkt && rbuf) {
            if (use_udp) {
                struct sockaddr_in from;
                socklen_t flen = sizeof(from);
                int n = (int)recvfrom(udp_rtp, (char *)pkt, 65535, 0, (struct sockaddr *)&from, &flen);
                if (n <= 0) break;
                bytes_in_sec += (size_t)n;
                process_rtp_packet(st, pkt, (size_t)n, fu_buf, &fu_len, &fu_active, &frames_in_sec);
            } else {
                int ch = tcpbuf_getc(&tb);
                if (ch < 0) break;
                if (ch == 'R') {
                    /* Drain in-band RTSP/1.0 keep-alive response cleanly up to blank line (\r\n\r\n) */
                    int nl_streak = 0;
                    while (nl_streak < 2) {
                        int c2 = tcpbuf_getc(&tb);
                        if (c2 < 0) { ch = -1; break; }
                        if (c2 == '\r') continue;
                        if (c2 == '\n') nl_streak++;
                        else nl_streak = 0;
                    }
                    if (ch < 0) break;
                    continue;
                }
                if (ch != '$') continue;
                uint8_t ihdr[3];
                if (!tcpbuf_read_exact(&tb, ihdr, 3)) break;
                uint8_t channel = ihdr[0];
                uint16_t plen = (uint16_t)((ihdr[1] << 8) | ihdr[2]);
                if (plen == 0) continue;
                if (!tcpbuf_read_exact(&tb, pkt, plen)) break;
                bytes_in_sec += plen;
                if (channel == rtp_channel) {
                    process_rtp_packet(st, pkt, plen, fu_buf, &fu_len, &fu_active, &frames_in_sec);
                }
            }

            int64_t now_mono = omni_monotonic_ms();
            if (now_mono - stat_start >= 1000) {
                omni_mutex_lock(&st->lock);
                st->telemetry.fps = frames_in_sec;
                st->telemetry.bitrate_kbps = (int)((bytes_in_sec * 8) / 1000);
                omni_mutex_unlock(&st->lock);
                frames_in_sec = 0; bytes_in_sec = 0;
                stat_start = now_mono;
            }
            if (now_mono - last_ka >= 25000) {
                snprintf(req, sizeof(req), "GET_PARAMETER %s RTSP/1.0\r\nCSeq: %d\r\nSession: %s\r\n\r\n",
                         base_uri, cseq++, session_id);
                omni_socket_send_all(sock, req, strlen(req));
                last_ka = now_mono;
            }
        }
        free(rbuf);
        free(pkt);

        if (st->running) {
            snprintf(req, sizeof(req), "TEARDOWN %s RTSP/1.0\r\nCSeq: %d\r\nSession: %s\r\n\r\n",
                     base_uri, cseq++, session_id);
            omni_socket_send_all(sock, req, strlen(req));
        }
        omni_mutex_lock(&st->lock);
        st->active_sock = OMNI_INVALID_SOCKET;
        st->active_udp_sock = OMNI_INVALID_SOCKET;
        st->active_rtcp_sock = OMNI_INVALID_SOCKET;
        st->telemetry.is_live = false;
        st->telemetry.fps = 0;
        st->telemetry.bitrate_kbps = 0;
        omni_mutex_unlock(&st->lock);
        omni_socket_close(udp_rtp); omni_socket_close(udp_rtcp);
        omni_socket_close(sock);
    }

    media_decoder_destroy(st->decoder);
    st->decoder = NULL;
    free(sdp);
    free(fu_buf);
    return NULL;
}

void rtsp_manager_init(RtspStreamManager *mgr) {
    memset(mgr, 0, sizeof(*mgr));
    omni_mutex_init(&mgr->lock);
    for (int i = 0; i < OMNI_MAX_CAMERAS; i++) {
        omni_mutex_init(&mgr->streams[i].lock);
        omni_cond_init(&mgr->streams[i].fmp4_cond);
        mgr->streams[i].active_sock = OMNI_INVALID_SOCKET;
        mgr->streams[i].active_udp_sock = OMNI_INVALID_SOCKET;
        mgr->streams[i].active_rtcp_sock = OMNI_INVALID_SOCKET;
    }
    mgr->has_ffmpeg = media_decoder_available() || omni_is_command_available("ffmpeg");
}

void rtsp_manager_destroy(RtspStreamManager *mgr) {
    rtsp_manager_stop_all(mgr);
    for (int i = 0; i < OMNI_MAX_CAMERAS; i++) {
        omni_cond_destroy(&mgr->streams[i].fmp4_cond);
        omni_mutex_destroy(&mgr->streams[i].lock);
    }
    omni_mutex_destroy(&mgr->lock);
}

void rtsp_manager_set_callbacks(RtspStreamManager *mgr, rtsp_nalu_cb nalu_cb, void *nalu_ud,
                                rtsp_decoded_cb dec_cb, void *dec_ud) {
    omni_mutex_lock(&mgr->lock);
    mgr->on_nalu = nalu_cb; mgr->on_nalu_ud = nalu_ud;
    mgr->on_decoded = dec_cb; mgr->on_decoded_ud = dec_ud;
    for (int i = 0; i < OMNI_MAX_CAMERAS; i++) {
        if (!mgr->streams[i].in_use) continue;
        mgr->streams[i].on_nalu = nalu_cb; mgr->streams[i].on_nalu_ud = nalu_ud;
        mgr->streams[i].on_decoded = dec_cb; mgr->streams[i].on_decoded_ud = dec_ud;
    }
    omni_mutex_unlock(&mgr->lock);
}

void rtsp_manager_sync_camera(RtspStreamManager *mgr, const CameraEntity *cam) {
    if (!mgr || !cam || !cam->id[0]) return;
    omni_mutex_lock(&mgr->lock);
    RtspCameraStream *found = NULL;
    RtspCameraStream *free_slot = NULL;
    for (int i = 0; i < OMNI_MAX_CAMERAS; i++) {
        if (mgr->streams[i].in_use && strcmp(mgr->streams[i].camera.id, cam->id) == 0) {
            found = &mgr->streams[i];
            break;
        }
        if (!mgr->streams[i].in_use && !free_slot) free_slot = &mgr->streams[i];
    }
    if (!found) {
        if (!free_slot) { omni_mutex_unlock(&mgr->lock); return; }
        found = free_slot;
        omni_mutex_lock(&found->lock);
        found->running = false;
        found->thread_started = false;
        found->is_hevc = false;
        found->vps_len = 0; found->sps_len = 0; found->pps_len = 0;
        free(found->last_jpeg); found->last_jpeg = NULL; found->last_jpeg_len = 0;
        for (int r = 0; r < OMNI_FMP4_RING_CAP; r++) {
            free(found->fmp4_ring[r].data);
            found->fmp4_ring[r].data = NULL;
            found->fmp4_ring[r].cap = 0;
            found->fmp4_ring[r].len = 0;
            found->fmp4_ring[r].ws_off = 0;
            found->fmp4_ring[r].ws_len = 0;
            found->fmp4_ring[r].seq = 0;
        }
        free(found->fmp4_stage_buf);
        found->fmp4_stage_buf = NULL;
        found->fmp4_stage_cap = 0;
        found->fmp4_seq = 0; found->fmp4_base_ts = 0;
        found->has_last_rtp_ts = false; found->last_good_dur_ts = 0; found->last_fmp4_pts_ms = 0;
        memset(&found->telemetry, 0, sizeof(found->telemetry));
        found->in_use = true;
        omni_mutex_unlock(&found->lock);
        mgr->count++;
    } else if (found->thread_started) {
        bool conn_changed = strcmp(found->camera.rtsp_url, cam->rtsp_url) != 0 ||
                            strcmp(found->camera.username, cam->username) != 0 ||
                            strcmp(found->camera.password, cam->password) != 0 ||
                            found->camera.transport != cam->transport ||
                            !cam->is_enabled;
        if (conn_changed) {
            omni_mutex_lock(&found->lock);
            found->running = false;
            rtsp_interrupt_sockets_locked(found);
            omni_mutex_unlock(&found->lock);
            omni_thread_t old_t = found->thread;
            found->thread_started = false;
            omni_mutex_unlock(&mgr->lock);
            omni_thread_join(old_t);
            omni_mutex_lock(&mgr->lock);
            omni_mutex_lock(&found->lock);
            found->is_hevc = false;
            found->vps_len = 0; found->sps_len = 0; found->pps_len = 0;
            found->has_last_rtp_ts = false; found->last_good_dur_ts = 0; found->last_fmp4_pts_ms = 0;
            memset(&found->telemetry, 0, sizeof(found->telemetry));
            omni_mutex_unlock(&found->lock);
        }
    }
    omni_mutex_lock(&found->lock);
    found->camera = *cam;
    found->on_nalu = mgr->on_nalu; found->on_nalu_ud = mgr->on_nalu_ud;
    found->on_decoded = mgr->on_decoded; found->on_decoded_ud = mgr->on_decoded_ud;
    omni_mutex_unlock(&found->lock);

    if (cam->is_enabled && !found->thread_started) {
        found->running = true;
        if (omni_thread_create(&found->thread, rtsp_stream_worker, found)) found->thread_started = true;
    }
    omni_mutex_unlock(&mgr->lock);
}

void rtsp_manager_remove_camera(RtspStreamManager *mgr, const char *camera_id) {
    omni_mutex_lock(&mgr->lock);
    for (int i = 0; i < OMNI_MAX_CAMERAS; i++) {
        if (mgr->streams[i].in_use && strcmp(mgr->streams[i].camera.id, camera_id) == 0) {
            RtspCameraStream *st = &mgr->streams[i];
            omni_mutex_lock(&st->lock);
            st->running = false;
            st->in_use = false;
            rtsp_interrupt_sockets_locked(st);
            omni_mutex_unlock(&st->lock);
            if (st->thread_started) {
                omni_thread_t t = st->thread;
                st->thread_started = false;
                omni_mutex_unlock(&mgr->lock);
                omni_thread_join(t);
                omni_mutex_lock(&mgr->lock);
            }
            omni_mutex_lock(&st->lock);
            free(st->last_jpeg); st->last_jpeg = NULL; st->last_jpeg_len = 0;
            for (int r = 0; r < OMNI_FMP4_RING_CAP; r++) {
                free(st->fmp4_ring[r].data);
                st->fmp4_ring[r].data = NULL;
                st->fmp4_ring[r].cap = 0;
                st->fmp4_ring[r].len = 0;
                st->fmp4_ring[r].ws_off = 0;
                st->fmp4_ring[r].ws_len = 0;
                st->fmp4_ring[r].seq = 0;
            }
            free(st->fmp4_stage_buf);
            st->fmp4_stage_buf = NULL;
            st->fmp4_stage_cap = 0;
            omni_mutex_unlock(&st->lock);
            if (mgr->count > 0) mgr->count--;
            break;
        }
    }
    omni_mutex_unlock(&mgr->lock);
}

void rtsp_manager_stop_all(RtspStreamManager *mgr) {
    omni_mutex_lock(&mgr->lock);
    for (int i = 0; i < OMNI_MAX_CAMERAS; i++) {
        if (mgr->streams[i].in_use) {
            omni_mutex_lock(&mgr->streams[i].lock);
            mgr->streams[i].running = false;
            mgr->streams[i].in_use = false;
            rtsp_interrupt_sockets_locked(&mgr->streams[i]);
            omni_mutex_unlock(&mgr->streams[i].lock);
        }
    }
    omni_mutex_unlock(&mgr->lock);
    for (int i = 0; i < OMNI_MAX_CAMERAS; i++) {
        if (mgr->streams[i].thread_started) {
            omni_thread_join(mgr->streams[i].thread);
            mgr->streams[i].thread_started = false;
        }
        omni_mutex_lock(&mgr->streams[i].lock);
        free(mgr->streams[i].last_jpeg); mgr->streams[i].last_jpeg = NULL;
        for (int r = 0; r < OMNI_FMP4_RING_CAP; r++) {
            free(mgr->streams[i].fmp4_ring[r].data);
            mgr->streams[i].fmp4_ring[r].data = NULL;
            mgr->streams[i].fmp4_ring[r].cap = 0;
            mgr->streams[i].fmp4_ring[r].len = 0;
            mgr->streams[i].fmp4_ring[r].ws_off = 0;
            mgr->streams[i].fmp4_ring[r].ws_len = 0;
            mgr->streams[i].fmp4_ring[r].seq = 0;
        }
        free(mgr->streams[i].fmp4_stage_buf);
        mgr->streams[i].fmp4_stage_buf = NULL;
        mgr->streams[i].fmp4_stage_cap = 0;
        omni_mutex_unlock(&mgr->streams[i].lock);
    }
    mgr->count = 0;
}

bool rtsp_manager_get_telemetry(RtspStreamManager *mgr, const char *camera_id, StreamTelemetry *out) {
    memset(out, 0, sizeof(*out));
    omni_mutex_lock(&mgr->lock);
    for (int i = 0; i < OMNI_MAX_CAMERAS; i++) {
        if (mgr->streams[i].in_use && strcmp(mgr->streams[i].camera.id, camera_id) == 0) {
            omni_mutex_lock(&mgr->streams[i].lock);
            *out = mgr->streams[i].telemetry;
            omni_mutex_unlock(&mgr->streams[i].lock);
            omni_mutex_unlock(&mgr->lock);
            return true;
        }
    }
    omni_mutex_unlock(&mgr->lock);
    return false;
}

bool rtsp_manager_get_hevc_info(RtspStreamManager *mgr, const char *camera_id,
                                bool *out_is_hevc, uint8_t *vps, size_t *vps_len) {
    if (out_is_hevc) *out_is_hevc = false;
    size_t max_vps = vps_len ? *vps_len : 0;
    if (vps_len) *vps_len = 0;
    omni_mutex_lock(&mgr->lock);
    for (int i = 0; i < OMNI_MAX_CAMERAS; i++) {
        if (mgr->streams[i].in_use && strcmp(mgr->streams[i].camera.id, camera_id) == 0) {
            omni_mutex_lock(&mgr->streams[i].lock);
            if (out_is_hevc) *out_is_hevc = mgr->streams[i].is_hevc;
            if (vps && vps_len && mgr->streams[i].vps_len > 0) {
                size_t n = mgr->streams[i].vps_len;
                if (n > max_vps) n = max_vps;
                memcpy(vps, mgr->streams[i].vps, n);
                *vps_len = n;
            }
            omni_mutex_unlock(&mgr->streams[i].lock);
            omni_mutex_unlock(&mgr->lock);
            return true;
        }
    }
    omni_mutex_unlock(&mgr->lock);
    return false;
}

void rtsp_manager_set_recording_flag(RtspStreamManager *mgr, const char *camera_id, bool rec) {
    omni_mutex_lock(&mgr->lock);
    for (int i = 0; i < OMNI_MAX_CAMERAS; i++) {
        if (mgr->streams[i].in_use && strcmp(mgr->streams[i].camera.id, camera_id) == 0) {
            omni_mutex_lock(&mgr->streams[i].lock);
            mgr->streams[i].telemetry.is_recording = rec;
            omni_mutex_unlock(&mgr->streams[i].lock);
            break;
        }
    }
    omni_mutex_unlock(&mgr->lock);
}

bool rtsp_manager_get_sps_pps(RtspStreamManager *mgr, const char *camera_id,
                              uint8_t *sps, size_t *sps_len, uint8_t *pps, size_t *pps_len) {
    size_t max_sps = sps_len ? *sps_len : 0;
    size_t max_pps = pps_len ? *pps_len : 0;
    if (sps_len) *sps_len = 0;
    if (pps_len) *pps_len = 0;
    omni_mutex_lock(&mgr->lock);
    for (int i = 0; i < OMNI_MAX_CAMERAS; i++) {
        if (mgr->streams[i].in_use && strcmp(mgr->streams[i].camera.id, camera_id) == 0) {
            omni_mutex_lock(&mgr->streams[i].lock);
            if (sps && sps_len) {
                size_t n = mgr->streams[i].sps_len;
                if (n > max_sps) n = max_sps;
                memcpy(sps, mgr->streams[i].sps, n);
                *sps_len = n;
            }
            if (pps && pps_len) {
                size_t n = mgr->streams[i].pps_len;
                if (n > max_pps) n = max_pps;
                memcpy(pps, mgr->streams[i].pps, n);
                *pps_len = n;
            }
            omni_mutex_unlock(&mgr->streams[i].lock);
            omni_mutex_unlock(&mgr->lock);
            return true;
        }
    }
    omni_mutex_unlock(&mgr->lock);
    return false;
}

bool rtsp_manager_capture_jpeg(RtspStreamManager *mgr, const char *camera_id,
                               uint8_t **out_jpeg, size_t *out_len) {
    *out_jpeg = NULL; *out_len = 0;
    omni_mutex_lock(&mgr->lock);
    for (int i = 0; i < OMNI_MAX_CAMERAS; i++) {
        if (mgr->streams[i].in_use && strcmp(mgr->streams[i].camera.id, camera_id) == 0) {
            RtspCameraStream *st = &mgr->streams[i];
            omni_mutex_lock(&st->lock);
            st->jpeg_demand_ms = omni_monotonic_ms();
            if (st->last_jpeg && st->last_jpeg_len > 0) {
                *out_jpeg = (uint8_t *)malloc(st->last_jpeg_len);
                if (*out_jpeg) {
                    memcpy(*out_jpeg, st->last_jpeg, st->last_jpeg_len);
                    *out_len = st->last_jpeg_len;
                }
            }
            omni_mutex_unlock(&st->lock);
            omni_mutex_unlock(&mgr->lock);
            return *out_jpeg != NULL;
        }
    }
    omni_mutex_unlock(&mgr->lock);
    return false;
}

int rtsp_manager_find_slot(RtspStreamManager *mgr, const char *camera_id) {
    if (!mgr || !camera_id || !camera_id[0]) return -1;
    int idx = -1;
    omni_mutex_lock(&mgr->lock);
    for (int i = 0; i < OMNI_MAX_CAMERAS; i++) {
        if (mgr->streams[i].in_use && strcmp(mgr->streams[i].camera.id, camera_id) == 0) {
            idx = i;
            break;
        }
    }
    omni_mutex_unlock(&mgr->lock);
    return idx;
}

static bool rtsp_wait_fmp4_stream(RtspCameraStream *st, const char *camera_id,
                                  uint32_t *in_out_seq, bool *out_is_keyframe,
                                  uint8_t **io_buf, size_t *io_cap, size_t headroom,
                                  bool preframed_ws, size_t *out_len, int timeout_ms) {
    *out_len = 0;
    if (out_is_keyframe) *out_is_keyframe = false;
    if (!st) return false;

    omni_mutex_lock(&st->lock);
    if (!st->in_use || (camera_id && strcmp(st->camera.id, camera_id) != 0)) {
        omni_mutex_unlock(&st->lock);
        return false;
    }

    if (st->in_use && st->running && st->fmp4_seq <= *in_out_seq && timeout_ms > 0) {
        omni_cond_timedwait(&st->fmp4_cond, &st->lock, timeout_ms);
    }

    bool ok = false;
    if (st->in_use && (!camera_id || strcmp(st->camera.id, camera_id) == 0) && st->fmp4_seq > *in_out_seq) {
        uint32_t want = 0;
        if (*in_out_seq == 0 || (st->fmp4_seq - *in_out_seq) >= (OMNI_FMP4_RING_CAP - 2)) {
            uint32_t oldest = (st->fmp4_seq >= OMNI_FMP4_RING_CAP) ? (st->fmp4_seq - OMNI_FMP4_RING_CAP + 1) : 1;
            uint32_t best_key = 0;
            for (uint32_t q = st->fmp4_seq; q >= oldest; q--) {
                Fmp4RingSlot *sl = &st->fmp4_ring[q % OMNI_FMP4_RING_CAP];
                if (sl->data && sl->seq == q && sl->is_keyframe) { best_key = q; break; }
                if (q == oldest) break;
            }
            want = best_key ? best_key : st->fmp4_seq;
        } else {
            want = *in_out_seq + 1;
        }
        Fmp4RingSlot *sl = &st->fmp4_ring[want % OMNI_FMP4_RING_CAP];
        if (sl->data && sl->len > 0 && sl->seq == want) {
            const uint8_t *src = preframed_ws ? (sl->data + sl->ws_off) : (sl->data + OMNI_FMP4_WS_HEADROOM);
            size_t copy_len = preframed_ws ? sl->ws_len : sl->len;
            size_t need = headroom + copy_len;
            if (*io_cap < need) {
                size_t nc = *io_cap ? *io_cap * 2 : 65536;
                while (nc < need) nc *= 2;
                uint8_t *nb = (uint8_t *)realloc(*io_buf, nc);
                if (nb) { *io_buf = nb; *io_cap = nc; }
            }
            if (*io_buf && *io_cap >= need) {
                memcpy(*io_buf + headroom, src, copy_len);
                *out_len = copy_len;
                *in_out_seq = sl->seq;
                if (out_is_keyframe) *out_is_keyframe = sl->is_keyframe;
                ok = true;
            }
        }
    }
    omni_mutex_unlock(&st->lock);
    return ok;
}

bool rtsp_manager_wait_fmp4_slot_ws_into(RtspStreamManager *mgr, int slot_idx, const char *camera_id,
                                         uint32_t *in_out_seq, bool *out_is_keyframe,
                                         uint8_t **io_buf, size_t *io_cap,
                                         size_t *out_len, int timeout_ms) {
    if (!mgr || slot_idx < 0 || slot_idx >= OMNI_MAX_CAMERAS) { *out_len = 0; return false; }
    /* ZERO global mgr->lock contention: locks ONLY this camera's own mutex! */
    return rtsp_wait_fmp4_stream(&mgr->streams[slot_idx], camera_id, in_out_seq, out_is_keyframe,
                                 io_buf, io_cap, 0, true, out_len, timeout_ms);
}

static bool rtsp_wait_fmp4_common(RtspStreamManager *mgr, const char *camera_id,
                                  uint32_t *in_out_seq, bool *out_is_keyframe,
                                  uint8_t **io_buf, size_t *io_cap, size_t headroom,
                                  bool preframed_ws, size_t *out_len, int timeout_ms) {
    int idx = rtsp_manager_find_slot(mgr, camera_id);
    if (idx < 0) { *out_len = 0; return false; }
    return rtsp_wait_fmp4_stream(&mgr->streams[idx], camera_id, in_out_seq, out_is_keyframe,
                                 io_buf, io_cap, headroom, preframed_ws, out_len, timeout_ms);
}

bool rtsp_manager_wait_fmp4_into(RtspStreamManager *mgr, const char *camera_id,
                                 uint32_t *in_out_seq, bool *out_is_keyframe,
                                 uint8_t **io_buf, size_t *io_cap, size_t headroom,
                                 size_t *out_len, int timeout_ms) {
    return rtsp_wait_fmp4_common(mgr, camera_id, in_out_seq, out_is_keyframe,
                                 io_buf, io_cap, headroom, false, out_len, timeout_ms);
}

bool rtsp_manager_wait_fmp4_ws_into(RtspStreamManager *mgr, const char *camera_id,
                                    uint32_t *in_out_seq, bool *out_is_keyframe,
                                    uint8_t **io_buf, size_t *io_cap,
                                    size_t *out_len, int timeout_ms) {
    return rtsp_wait_fmp4_common(mgr, camera_id, in_out_seq, out_is_keyframe,
                                 io_buf, io_cap, 0, true, out_len, timeout_ms);
}

bool rtsp_manager_wait_fmp4_segment(RtspStreamManager *mgr, const char *camera_id,
                                    uint32_t *in_out_seq, bool *out_is_keyframe,
                                    uint8_t **out_buf, size_t *out_len, int timeout_ms) {
    *out_buf = NULL; *out_len = 0;
    size_t cap = 0;
    if (!rtsp_manager_wait_fmp4_into(mgr, camera_id, in_out_seq, out_is_keyframe,
                                     out_buf, &cap, 0, out_len, timeout_ms)) {
        free(*out_buf); *out_buf = NULL;
        return false;
    }
    return true;
}

bool rtsp_manager_get_fmp4_segment(RtspStreamManager *mgr, const char *camera_id,
                                   uint32_t *in_out_seq, bool *out_is_keyframe,
                                   uint8_t **out_buf, size_t *out_len) {
    return rtsp_manager_wait_fmp4_segment(mgr, camera_id, in_out_seq, out_is_keyframe,
                                          out_buf, out_len, 0);
}
