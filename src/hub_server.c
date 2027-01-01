#include "hub_server.h"
#include "hub_ui.h"
#include "qr_svg.h"
#include "crypto.h"
#include "json_util.h"
#include "discovery.h"
#include "onvif_ptz.h"
#include "timeline.h"
#include "mp4_muxer.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

typedef struct {
    omni_socket_t sock;
#ifdef OMNI_HAVE_OPENSSL
    SSL *ssl;
#endif
} HubConn;

static int conn_recv(HubConn *c, void *buf, size_t len) {
#ifdef OMNI_HAVE_OPENSSL
    if (c->ssl) return SSL_read(c->ssl, buf, (int)len);
#endif
    return (int)recv(c->sock, (char *)buf, (int)len, 0);
}

static int conn_send_all(HubConn *c, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    size_t sent = 0;
    while (sent < len) {
        int n;
#ifdef OMNI_HAVE_OPENSSL
        if (c->ssl) n = SSL_write(c->ssl, p + sent, (int)(len - sent));
        else
#endif
            n = (int)send(c->sock, (const char *)(p + sent), (int)(len - sent), 0);
        if (n <= 0) return -1;
        sent += (size_t)n;
    }
    return (int)sent;
}

bool hub_parse_byte_range(const char *range_header, int64_t total_len, HttpByteRange *out) {
    memset(out, 0, sizeof(*out));
    out->total = total_len;
    if (!range_header || total_len <= 0) return false;
    const char *eq = omni_strcasestr(range_header, "bytes=");
    if (!eq) return false;
    eq += 6;
    const char *dash = strchr(eq, '-');
    if (!dash) return false;
    if (dash == eq) {
        int64_t suffix = strtoll(dash + 1, NULL, 10);
        if (suffix <= 0) return false;
        out->start = total_len > suffix ? (total_len - suffix) : 0;
        out->end = total_len - 1;
    } else {
        out->start = strtoll(eq, NULL, 10);
        if (dash[1] == '\0' || dash[1] == ',' || dash[1] == '\r' || dash[1] == '\n') out->end = total_len - 1;
        else out->end = strtoll(dash + 1, NULL, 10);
    }
    if (out->start < 0 || out->start >= total_len || out->end < out->start) return false;
    if (out->end >= total_len) out->end = total_len - 1;
    out->valid = true;
    return true;
}

bool hub_ip_allowed_for_scope(const char *client_ip, HubAccessScope scope) {
    if (scope == HUB_SCOPE_ALL_INTERFACES) return true;
    if (!client_ip || strcmp(client_ip, "127.0.0.1") == 0 || strcmp(client_ip, "::1") == 0) return true;
    EndpointKind k = omni_classify_ip(NULL, client_ip);
    if (scope == HUB_SCOPE_VPN_ONLY) {
        return k == ENDPOINT_TAILSCALE || k == ENDPOINT_WIREGUARD || k == ENDPOINT_ZEROTIER || k == ENDPOINT_VPN_TUNNEL;
    }
    if (scope == HUB_SCOPE_LAN_AND_VPN) {
        return k == ENDPOINT_TAILSCALE || k == ENDPOINT_WIREGUARD || k == ENDPOINT_ZEROTIER ||
               k == ENDPOINT_VPN_TUNNEL || k == ENDPOINT_WIFI_LAN || k == ENDPOINT_HOTSPOT_USB;
    }
    return true;
}

static void send_http_response(HubConn *c, int code, const char *status_text,
                               const char *content_type, const char *extra_hdrs,
                               const void *body, size_t body_len) {
    char hdr[2048];
    int hlen = snprintf(hdr, sizeof(hdr),
        "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\nCache-Control: no-store\r\n%sConnection: keep-alive\r\nKeep-Alive: timeout=1, max=64\r\n\r\n",
        code, status_text, content_type, body_len, extra_hdrs ? extra_hdrs : "");
    /* Coalesce header + small JSON body into ONE single TCP packet! */
    if (body && body_len > 0 && (size_t)hlen + body_len <= sizeof(hdr)) {
        memcpy(hdr + hlen, body, body_len);
        conn_send_all(c, hdr, (size_t)hlen + body_len);
        return;
    }
    conn_send_all(c, hdr, (size_t)hlen);
    if (body && body_len > 0) conn_send_all(c, body, body_len);
}

static void send_json(HubConn *c, int code, const char *json) {
    send_http_response(c, code, code == 200 ? "OK" : (code == 401 ? "Unauthorized" : "Error"),
                       "application/json; charset=utf-8", NULL, json, strlen(json));
}

static bool extract_header(const char *req, const char *name, char *out, size_t cap) {
    out[0] = '\0';
    size_t nlen = strlen(name);
    const char *p = strchr(req, '\n');
    while (p && *p) {
        p++;
        if (*p == '\r' || *p == '\n') break;
        const char *eol = strchr(p, '\n');
        size_t llen = eol ? (size_t)(eol - p) : strlen(p);
        while (llen > 0 && (p[llen-1] == '\r' || p[llen-1] == '\n')) llen--;
        if (llen > nlen && omni_strncasecmp(p, name, nlen) == 0 && p[nlen] == ':') {
            const char *v = p + nlen + 1;
            while (*v == ' ' || *v == '\t') v++;
            size_t vlen = (size_t)((p + llen) - v);
            if (vlen >= cap) vlen = cap - 1;
            memcpy(out, v, vlen); out[vlen] = '\0';
            return true;
        }
        p = eol;
    }
    return false;
}

static bool check_session_valid(RemoteHubServer *srv, const char *sid) {
    if (!sid || !sid[0]) return false;
    int64_t now = omni_now_ms();
    bool ok = false;
    omni_mutex_lock(&srv->lock);
    for (int i = 0; i < HUB_MAX_SESSIONS; i++) {
        if (srv->sessions[i].token[0] && srv->sessions[i].expires_ms > now &&
            strlen(sid) == strlen(srv->sessions[i].token) &&
            omni_ct_equal(srv->sessions[i].token, sid, strlen(srv->sessions[i].token))) {
            srv->sessions[i].expires_ms = now + 12LL * 3600LL * 1000LL;
            ok = true;
            break;
        }
    }
    omni_mutex_unlock(&srv->lock);
    return ok;
}

static void create_session(RemoteHubServer *srv, char out_token[65]) {
    omni_random_hex(out_token, 32);
    int64_t now = omni_now_ms();
    omni_mutex_lock(&srv->lock);
    int slot = 0;
    for (int i = 0; i < HUB_MAX_SESSIONS; i++) {
        if (!srv->sessions[i].token[0] || srv->sessions[i].expires_ms <= now) { slot = i; break; }
    }
    omni_strlcpy(srv->sessions[slot].token, out_token, sizeof(srv->sessions[slot].token));
    srv->sessions[slot].expires_ms = now + 12LL * 3600LL * 1000LL;
    omni_mutex_unlock(&srv->lock);
}

static void revoke_session(RemoteHubServer *srv, const char *sid) {
    if (!sid || !sid[0]) return;
    omni_mutex_lock(&srv->lock);
    for (int i = 0; i < HUB_MAX_SESSIONS; i++) {
        if (strcmp(srv->sessions[i].token, sid) == 0) {
            srv->sessions[i].token[0] = '\0';
            srv->sessions[i].expires_ms = 0;
        }
    }
    omni_mutex_unlock(&srv->lock);
}

static bool check_request_auth(RemoteHubServer *srv, const char *req, const char *query) {
    char cookie[2048];
    if (extract_header(req, "Cookie", cookie, sizeof(cookie))) {
        const char *sid = strstr(cookie, "omniview_sid=");
        if (sid) {
            sid += 13;
            char tok[128] = {0};
            size_t i = 0;
            while (sid[i] && sid[i] != ';' && sid[i] != ' ' && i + 1 < sizeof(tok)) { tok[i] = sid[i]; i++; }
            if (check_session_valid(srv, tok)) return true;
        }
    }
    char xsid[128];
    if (extract_header(req, "X-Session-Token", xsid, sizeof(xsid)) && check_session_valid(srv, xsid)) return true;
    if (query && query[0]) {
        const char *qsid = query;
        while ((qsid = strstr(qsid, "sid=")) != NULL) {
            if (qsid == query || qsid[-1] == '&') {
                qsid += 4;
                char tok[128] = {0};
                size_t i = 0;
                while (qsid[i] && qsid[i] != '&' && i + 1 < sizeof(tok)) { tok[i] = qsid[i]; i++; }
                if (check_session_valid(srv, tok)) return true;
                break;
            }
            qsid += 4;
        }
    }
    RemoteHubConfig cfg;
    db_get_hub_config(srv->db, &cfg);
    if (cfg.api_key_enabled && cfg.api_key_sha256_hex[0]) {
        char key[256] = {0};
        if (!extract_header(req, "X-API-Key", key, sizeof(key))) {
            char auth[300];
            if (extract_header(req, "Authorization", auth, sizeof(auth)) &&
                omni_strncasecmp(auth, "Bearer ", 7) == 0) omni_strlcpy(key, auth + 7, sizeof(key));
        }
        if (key[0]) {
            char hex[65];
            omni_sha256_hex((const uint8_t *)key, strlen(key), hex);
            if (omni_ct_equal(hex, cfg.api_key_sha256_hex, 64)) return true;
        }
    }
    return false;
}

static bool is_ip_rate_limited(RemoteHubServer *srv, const char *ip) {
    int64_t now = omni_now_ms();
    bool locked = false;
    omni_mutex_lock(&srv->lock);
    for (int i = 0; i < HUB_MAX_RATELIMIT; i++) {
        if (strcmp(srv->ratelimits[i].ip, ip) == 0 && srv->ratelimits[i].locked_until_ms > now) {
            locked = true; break;
        }
    }
    omni_mutex_unlock(&srv->lock);
    return locked;
}

static void record_auth_failure(RemoteHubServer *srv, const char *ip) {
    int64_t now = omni_now_ms();
    omni_mutex_lock(&srv->lock);
    int slot = -1;
    for (int i = 0; i < HUB_MAX_RATELIMIT; i++) {
        if (strcmp(srv->ratelimits[i].ip, ip) == 0) { slot = i; break; }
        if (slot < 0 && !srv->ratelimits[i].ip[0]) slot = i;
    }
    if (slot < 0) slot = 0;
    omni_strlcpy(srv->ratelimits[slot].ip, ip, sizeof(srv->ratelimits[slot].ip));
    srv->ratelimits[slot].fails++;
    if (srv->ratelimits[slot].fails >= 5) {
        srv->ratelimits[slot].locked_until_ms = now + 60000LL;
        srv->ratelimits[slot].fails = 0;
    }
    omni_mutex_unlock(&srv->lock);
}

/* RFC 6455 Binary WebSocket Frame Sender */
static bool ws_send_binary(HubConn *c, const uint8_t *data, size_t len) {
    uint8_t hdr[10];
    size_t hlen = 0;
    hdr[0] = 0x82; /* FIN | Binary */
    if (len < 126) {
        hdr[1] = (uint8_t)len;
        hlen = 2;
    } else if (len < 65536) {
        hdr[1] = 126;
        hdr[2] = (uint8_t)(len >> 8);
        hdr[3] = (uint8_t)(len & 0xFF);
        hlen = 4;
    } else {
        hdr[1] = 127;
        for (int i = 0; i < 8; i++) hdr[2 + i] = (uint8_t)((uint64_t)len >> ((7 - i) * 8));
        hlen = 10;
    }
    return conn_send_all(c, hdr, hlen) >= 0 && conn_send_all(c, data, len) >= 0;
}

static bool ws_drain_client_frames(HubConn *c) {
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(c->sock, &rfds);
    struct timeval tv = { 0, 0 };
    if (select((int)c->sock + 1, &rfds, NULL, NULL, &tv) > 0) {
        uint8_t tmp[256];
        int n = conn_recv(c, tmp, sizeof(tmp));
        if (n <= 0) return false;
        if ((tmp[0] & 0x0F) == 0x08) return false; /* WebSocket Close frame */
    }
    return true;
}

typedef struct {
    RemoteHubServer *srv;
    HubConn conn;
    char cam_id[64];
    char ws_key[128];
    bool is_ws;
} DetachedStreamArg;

static void *detached_stream_worker(void *arg) {
    DetachedStreamArg *da = (DetachedStreamArg *)arg;
    RemoteHubServer *srv = da->srv;
    HubConn conn = da->conn;

    if (da->is_ws) {
        char accept_in[256];
        snprintf(accept_in, sizeof(accept_in), "%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11", da->ws_key);
        uint8_t sha1[20];
        omni_sha1((const uint8_t *)accept_in, strlen(accept_in), sha1);
        char accept_b64[64];
        omni_base64_encode(sha1, 20, accept_b64, sizeof(accept_b64));

        char resp[512];
        snprintf(resp, sizeof(resp),
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            "Sec-WebSocket-Accept: %s\r\n\r\n", accept_b64);
        if (conn_send_all(&conn, resp, strlen(resp)) >= 0) {
            bool is_hevc = false;
            uint8_t vps[256], sps[256], pps[256];
            size_t vlen = sizeof(vps), slen = sizeof(sps), plen = sizeof(pps);
            /* Wait cleanly for real camera SPS/PPS (never send mismatched fallback SPS that poisons MSE!) */
            int wait_ticks = 0;
            while (srv->running) {
                vlen = sizeof(vps); slen = sizeof(sps); plen = sizeof(pps);
                rtsp_manager_get_hevc_info(srv->rtsp, da->cam_id, &is_hevc, vps, &vlen);
                rtsp_manager_get_sps_pps(srv->rtsp, da->cam_id, sps, &slen, pps, &plen);
                if (slen > 0 && plen > 0) break;
                if (!ws_drain_client_frames(&conn)) { srv = NULL; break; }
                if (++wait_ticks >= 200) { /* 10s WS keepalive ping while waiting for camera to connect */
                    uint8_t ping[2] = { 0x89, 0x00 };
                    if (conn_send_all(&conn, ping, 2) < 0) { srv = NULL; break; }
                    wait_ticks = 0;
                }
                omni_sleep_ms(50);
            }
            if (!srv || slen == 0 || plen == 0) goto ws_done;
            size_t init_len = 0;
            uint8_t *init_seg = is_hevc
                ? fmp4_build_init_segment_hevc(1280, 720, vlen ? vps : NULL, vlen,
                                               slen ? sps : NULL, slen, plen ? pps : NULL, plen, &init_len)
                : fmp4_build_init_segment(1280, 720, slen ? sps : NULL, slen,
                                          plen ? pps : NULL, plen, &init_len);
            bool ok = true;
            if (init_seg) {
                ok = ws_send_binary(&conn, init_seg, init_len);
                free(init_seg);
            }
            uint32_t last_seq = 0;
            bool got_keyframe = false;
            int64_t wait_start = omni_monotonic_ms();
            int idle_secs = 0;
            int frame_tick = 0;
            /* Single reusable TX buffer receiving pre-framed RFC 6455 packets -> 0 malloc/free & 1 send() per frame! */
            uint8_t *tx_buf = NULL;
            size_t tx_cap = 0;
            while (ok && srv->running) {
                if ((frame_tick++ & 15) == 0 && !ws_drain_client_frames(&conn)) break;
                size_t ws_len = 0; bool is_key = false;
                if (rtsp_manager_wait_fmp4_ws_into(srv->rtsp, da->cam_id, &last_seq,
                                                   &is_key, &tx_buf, &tx_cap, &ws_len, 1000)) {
                    if (!got_keyframe && !is_key && (omni_monotonic_ms() - wait_start) < 2500) {
                        continue;
                    }
                    got_keyframe = true;
                    ok = conn_send_all(&conn, tx_buf, ws_len) >= 0;
                    idle_secs = 0;
                } else {
                    if (!ws_drain_client_frames(&conn)) break;
                    if (++idle_secs >= 15) {
                        uint8_t ping[2] = { 0x89, 0x00 };
                        if (conn_send_all(&conn, ping, 2) < 0) break;
                        idle_secs = 0;
                    }
                }
            }
            free(tx_buf);
ws_done: ;
        }
    } else {
        const char *mhdr = "HTTP/1.1 200 OK\r\nContent-Type: multipart/x-mixed-replace; boundary=frame\r\nCache-Control: no-store\r\n\r\n";
        if (conn_send_all(&conn, mhdr, strlen(mhdr)) >= 0) {
            while (srv->running) {
                uint8_t *jpg = NULL; size_t jlen = 0;
                if (!rtsp_manager_capture_jpeg(srv->rtsp, da->cam_id, &jpg, &jlen)) { omni_sleep_ms(200); continue; }
                char part[128];
                snprintf(part, sizeof(part), "--frame\r\nContent-Type: image/jpeg\r\nContent-Length: %zu\r\n\r\n", jlen);
                if (conn_send_all(&conn, part, strlen(part)) < 0 ||
                    conn_send_all(&conn, jpg, jlen) < 0 ||
                    conn_send_all(&conn, "\r\n", 2) < 0) { free(jpg); break; }
                free(jpg);
                omni_sleep_ms(200);
            }
        }
    }

#ifdef OMNI_HAVE_OPENSSL
    if (conn.ssl) { SSL_shutdown(conn.ssl); SSL_free(conn.ssl); }
#endif
    omni_socket_close(conn.sock);
    omni_mutex_lock(&srv->lock);
    srv->active_connections--;
    omni_mutex_unlock(&srv->lock);
    free(da);
    return NULL;
}

static bool spawn_detached_stream(RemoteHubServer *srv, HubConn *c, const char *cam_id,
                                  const char *ws_key, bool is_ws) {
    DetachedStreamArg *da = (DetachedStreamArg *)calloc(1, sizeof(DetachedStreamArg));
    if (!da) return false;
    da->srv = srv;
    da->conn = *c;
    omni_strlcpy(da->cam_id, cam_id, sizeof(da->cam_id));
    if (ws_key) omni_strlcpy(da->ws_key, ws_key, sizeof(da->ws_key));
    da->is_ws = is_ws;
    omni_thread_t t;
    if (omni_thread_create(&t, detached_stream_worker, da)) {
        omni_thread_detach(t);
        return true;
    }
    free(da);
    return false;
}

static void stream_clip_file(HubConn *c, const char *file_path, const char *range_hdr,
                             bool head_only, bool as_download, const char *dl_name) {
    int64_t fsize = omni_file_size(file_path);
    if (fsize <= 0) { send_json(c, 404, "{\"error\":\"Clip file not found\"}"); return; }
    HttpByteRange r;
    bool partial = (!as_download) && hub_parse_byte_range(range_hdr, fsize, &r);
    int64_t start = partial ? r.start : 0;
    int64_t end = partial ? r.end : (fsize - 1);
    int64_t clen = end - start + 1;

    char disp[160] = {0};
    if (as_download) {
        snprintf(disp, sizeof(disp), "Content-Disposition: attachment; filename=\"%s.mp4\"\r\n",
                 (dl_name && dl_name[0]) ? dl_name : "omniview_clip");
    }

    char hdr[640];
    int hlen = partial
        ? snprintf(hdr, sizeof(hdr),
            "HTTP/1.1 206 Partial Content\r\nContent-Type: video/mp4\r\nAccept-Ranges: bytes\r\n"
            "Content-Range: bytes %lld-%lld/%lld\r\nContent-Length: %lld\r\nConnection: close\r\n\r\n",
            (long long)start, (long long)end, (long long)fsize, (long long)clen)
        : snprintf(hdr, sizeof(hdr),
            "HTTP/1.1 200 OK\r\nContent-Type: video/mp4\r\nAccept-Ranges: bytes\r\n%s"
            "Content-Length: %lld\r\nConnection: close\r\n\r\n", disp, (long long)clen);
    conn_send_all(c, hdr, (size_t)hlen);
    if (head_only) return;

    FILE *f = fopen(file_path, "rb");
    if (!f) return;
    setvbuf(f, NULL, _IOFBF, 65536);
    omni_socket_tune_low_latency(c->sock, 0, 524288);
#ifdef _WIN32
    _fseeki64(f, start, SEEK_SET);
#else
    fseeko(f, (off_t)start, SEEK_SET);
#endif
    uint8_t *buf = (uint8_t *)malloc(65536);
    if (!buf) { fclose(f); return; }
    int64_t rem = clen;
    while (rem > 0) {
        size_t to_read = (rem < 65536) ? (size_t)rem : 65536;
        size_t n = fread(buf, 1, to_read, f);
        if (n == 0) break;
        if (conn_send_all(c, buf, n) < 0) break;
        rem -= (int64_t)n;
    }
    free(buf);
    fclose(f);
}

static void handle_client_connection(RemoteHubServer *srv, omni_socket_t s, const char *client_ip, char *req) {
    omni_mutex_lock(&srv->lock);
    srv->active_connections++;
    omni_mutex_unlock(&srv->lock);

    omni_socket_set_timeout(s, 8000, 8000);
    HubConn conn;
    memset(&conn, 0, sizeof(conn));
    conn.sock = s;

#ifdef OMNI_HAVE_OPENSSL
    if (srv->tls_enabled && srv->ssl_ctx) {
        conn.ssl = SSL_new(srv->ssl_ctx);
        if (!conn.ssl) goto cleanup;
        SSL_set_fd(conn.ssl, (int)s);
        if (SSL_accept(conn.ssl) <= 0) goto cleanup;
    }
#endif

    RemoteHubConfig hcfg;
    db_get_hub_config(srv->db, &hcfg);
    if (!hub_ip_allowed_for_scope(client_ip, hcfg.access_scope)) {
        send_json(&conn, 403, "{\"error\":\"Blocked by Hub access scope\"}");
        goto cleanup;
    }

    if (!req) goto cleanup;

    for (int ka_iter = 0; ka_iter < 64 && srv->running; ka_iter++) {
    if (ka_iter > 0) {
        /* Keep socket alive 2.5s while advertising Keep-Alive: timeout=1 -> zero browser half-close races! */
        fd_set rfds; FD_ZERO(&rfds); FD_SET(s, &rfds);
        struct timeval tv = { 2, 500000 };
        if (select((int)s + 1, &rfds, NULL, NULL, &tv) <= 0) break;
    }
    omni_socket_set_timeout(s, 5000, 8000);
    size_t total = 0, hdr_end = 0;
    int content_len = 0;
    req[0] = '\0';
    while (total + 1 < 32768) {
        int n = conn_recv(&conn, req + total, 32767 - total);
        if (n <= 0) break;
        total += (size_t)n;
        req[total] = '\0';
        if (hdr_end == 0) {
            char *sep = strstr(req, "\r\n\r\n");
            if (sep) {
                hdr_end = (size_t)(sep - req + 4);
                char cl_str[32];
                if (extract_header(req, "Content-Length", cl_str, sizeof(cl_str))) {
                    content_len = atoi(cl_str);
                    if (content_len < 0) content_len = 0;
                    if (content_len > 32000) {
                        send_json(&conn, 413, "{\"error\":\"Payload too large\"}");
                        goto ka_done;
                    }
                }
                if (total >= hdr_end + (size_t)content_len) break;
            }
        } else if (total >= hdr_end + (size_t)content_len) break;
    }
    if (total == 0) break;

    char conn_hdr[64] = {0};
    extract_header(req, "Connection", conn_hdr, sizeof(conn_hdr));
    bool client_wants_close = omni_strcasestr(conn_hdr, "close") != NULL;

    char method[16] = {0}, raw_path[512] = {0};
    sscanf(req, "%15s %511s", method, raw_path);
    char path[512], query[256] = {0};
    char *qmark = strchr(raw_path, '?');
    if (qmark) {
        size_t plen = (size_t)(qmark - raw_path);
        if (plen >= sizeof(path)) plen = sizeof(path) - 1;
        memcpy(path, raw_path, plen); path[plen] = '\0';
        omni_strlcpy(query, qmark + 1, sizeof(query));
    } else {
        omni_strlcpy(path, raw_path, sizeof(path));
    }
    const char *body = hdr_end > 0 ? (req + hdr_end) : "";

    /* Public routes */
    if (strcmp(path, "/health") == 0) {
        send_json(&conn, 200, "{\"status\":\"ok\",\"engine\":\"omnirtsp-c\",\"version\":\"" OMNIRTSP_VERSION "\"}");
        if (client_wants_close) break; continue;
    }
    if (strcmp(path, "/") == 0 || strcmp(path, "/index.html") == 0) {
        static const char *UI_ETAG = "\"omniview-" OMNIRTSP_VERSION "\"";
        char inm[64] = {0};
        if (extract_header(req, "If-None-Match", inm, sizeof(inm)) && strstr(inm, UI_ETAG)) {
            send_http_response(&conn, 304, "Not Modified", "text/html; charset=utf-8",
                               "ETag: \"omniview-" OMNIRTSP_VERSION "\"\r\n", NULL, 0);
        } else {
            static size_t cached_html_len = 0;
            const char *html = hub_ui_get_html();
            if (!cached_html_len) cached_html_len = strlen(html);
            send_http_response(&conn, 200, "OK", "text/html; charset=utf-8",
                               "ETag: \"omniview-" OMNIRTSP_VERSION "\"\r\nCache-Control: no-cache\r\n",
                               html, cached_html_len);
        }
        if (client_wants_close) break; continue;
    }
    if (strcmp(path, "/api/login") == 0 && strcmp(method, "POST") == 0) {
        if (is_ip_rate_limited(srv, client_ip)) {
            send_json(&conn, 429, "{\"error\":\"Too many failed attempts. Try again in 60s.\"}");
            break;
        }
        char user[128] = {0}, pass[128] = {0};
        json_get_string(body, "username", user, sizeof(user));
        json_get_string(body, "password", pass, sizeof(pass));
        if (omni_strcasecmp(user, hcfg.username) == 0 && db_verify_hub_password(&hcfg, pass)) {
            char tok[65]; create_session(srv, tok);
            char ck[256], ok_json[160];
            snprintf(ck, sizeof(ck), "Set-Cookie: omniview_sid=%s; Path=/; HttpOnly; SameSite=Lax%s\r\n",
                     tok, srv->tls_enabled ? "; Secure" : "");
            snprintf(ok_json, sizeof(ok_json), "{\"ok\":true,\"token\":\"%s\"}", tok);
            send_http_response(&conn, 200, "OK", "application/json", ck, ok_json, strlen(ok_json));
        } else {
            record_auth_failure(srv, client_ip);
            send_json(&conn, 401, "{\"ok\":false,\"error\":\"Invalid credentials\"}");
        }
        if (client_wants_close) break; continue;
    }
    if (strcmp(path, "/api/logout") == 0 && strcmp(method, "POST") == 0) {
        char cookie[2048];
        if (extract_header(req, "Cookie", cookie, sizeof(cookie))) {
            const char *sid = strstr(cookie, "omniview_sid=");
            if (sid) {
                sid += 13; char tok[128] = {0}; size_t i = 0;
                while (sid[i] && sid[i] != ';' && i + 1 < sizeof(tok)) { tok[i] = sid[i]; i++; }
                revoke_session(srv, tok);
            }
        }
        send_http_response(&conn, 200, "OK", "application/json",
                           "Set-Cookie: omniview_sid=; Path=/; Max-Age=0; HttpOnly\r\n",
                           "{\"ok\":true}", 11);
        if (client_wants_close) break; continue;
    }

    if (!check_request_auth(srv, req, query)) {
        send_json(&conn, 401, "{\"error\":\"Authentication required\"}");
        if (client_wants_close) break; continue;
    }

    /* WebSocket fMP4 Live Video: detach from worker REST pool immediately! */
    if (strncmp(path, "/ws/cameras/", 12) == 0) {
        char ws_key[128] = {0};
        if (!extract_header(req, "Sec-WebSocket-Key", ws_key, sizeof(ws_key)) || !ws_key[0]) {
            send_json(&conn, 400, "{\"error\":\"Missing Sec-WebSocket-Key\"}");
            goto ka_done;
        }
        if (spawn_detached_stream(srv, &conn, path + 12, ws_key, true)) {
            return; /* ownership of conn transferred; req belongs to pool worker */
        }
        send_json(&conn, 503, "{\"error\":\"Too many streams\"}");
        goto ka_done;
    }

    /* GET /api/status (endpoints cached 30s to eliminate adapter enum overhead on 5s poll) */
    if (strcmp(path, "/api/status") == 0 && strcmp(method, "GET") == 0) {
        HubSystemHealth h;
        omni_get_system_health(srv->db->recordings_dir, srv->started_at_ms, &h);
        NetworkEndpoint eps[OMNI_MAX_ENDPOINTS];
        int ep_n = 0;
        int64_t now_m = omni_monotonic_ms();
        omni_mutex_lock(&srv->lock);
        bool stale = (srv->cached_eps_count == 0 || (now_m - srv->cached_eps_at_ms) >= 30000);
        if (!stale) {
            ep_n = srv->cached_eps_count;
            memcpy(eps, srv->cached_eps, (size_t)ep_n * sizeof(NetworkEndpoint));
        }
        omni_mutex_unlock(&srv->lock);
        if (stale) {
            ep_n = omni_enumerate_endpoints(hcfg.port, hcfg.external_url, eps, OMNI_MAX_ENDPOINTS);
            omni_mutex_lock(&srv->lock);
            srv->cached_eps_count = ep_n;
            memcpy(srv->cached_eps, eps, (size_t)ep_n * sizeof(NetworkEndpoint));
            srv->cached_eps_at_ms = now_m;
            omni_mutex_unlock(&srv->lock);
        }
        JsonBuf jb; jbuf_init(&jb, 2048);
        jbuf_append_raw(&jb, "{");
        jbuf_kv_str(&jb, "deviceName", h.device_name, true);
        jbuf_kv_str(&jb, "version", OMNIRTSP_VERSION, true);
        jbuf_kv_str(&jb, "locale", hcfg.locale, true);
        jbuf_kv_str(&jb, "dbEngine", db_using_sqlite(srv->db) ? "SQLite3-WAL" : "Memory", true);
        jbuf_kv_bool(&jb, "tlsEnabled", srv->tls_enabled, true);
        jbuf_kv_bool(&jb, "nativeDecoder", media_decoder_available(), true);
        jbuf_kv_int(&jb, "batteryPercent", h.battery_percent, true);
        jbuf_kv_bool(&jb, "isPluggedIn", h.is_plugged_in, true);
        jbuf_kv_int(&jb, "freeStorageMb", h.free_storage_mb, true);
        jbuf_kv_int(&jb, "totalStorageMb", h.total_storage_mb, true);
        jbuf_kv_double(&jb, "batteryTempC", h.battery_temp_c, true);
        jbuf_kv_int(&jb, "ramUsedPercent", h.ram_used_percent, true);
        jbuf_kv_int(&jb, "uptimeSeconds", h.uptime_seconds, true);
        jbuf_kv_str(&jb, "thermalStatus", h.thermal_status, true);
        jbuf_kv_int(&jb, "activeRecordings", recorder_active_count(srv->recorder), true);
        jbuf_kv_bool(&jb, "nodeRunning", srv->node ? srv->node->started : false, true);
        jbuf_append_raw(&jb, "\"endpoints\":[");
        for (int i = 0; i < ep_n; i++) {
            if (i > 0) jbuf_append_raw(&jb, ",");
            jbuf_append_raw(&jb, "{");
            jbuf_kv_str(&jb, "interface", eps[i].interface_name, true);
            jbuf_kv_str(&jb, "ip", eps[i].ip_address, true);
            jbuf_kv_int(&jb, "kind", eps[i].kind, true);
            jbuf_kv_str(&jb, "url", eps[i].url, false);
            jbuf_append_raw(&jb, "}");
        }
        jbuf_append_raw(&jb, "]}");
        send_json(&conn, 200, jb.data);
        jbuf_free(&jb);
    }
    else if (strcmp(path, "/api/cameras") == 0 && strcmp(method, "GET") == 0) {
        CameraEntity *cams = (CameraEntity *)malloc(OMNI_MAX_CAMERAS * sizeof(CameraEntity));
        int n = cams ? db_get_cameras(srv->db, cams, OMNI_MAX_CAMERAS) : 0;
        JsonBuf jb; jbuf_init(&jb, 4096);
        jbuf_append_raw(&jb, "[");
        for (int i = 0; i < n; i++) {
            StreamTelemetry tel;
            rtsp_manager_get_telemetry(srv->rtsp, cams[i].id, &tel);
            bool rec = recorder_is_recording(srv->recorder, cams[i].id);
            if (i > 0) jbuf_append_raw(&jb, ",");
            jbuf_append_raw(&jb, "{");
            jbuf_kv_str(&jb, "id", cams[i].id, true);
            jbuf_kv_str(&jb, "name", cams[i].name, true);
            jbuf_kv_str(&jb, "rtspUrl", cams[i].rtsp_url, true);
            jbuf_kv_str(&jb, "username", cams[i].username, true);
            jbuf_kv_str(&jb, "location", cams[i].location, true);
            jbuf_kv_int(&jb, "transport", cams[i].transport, true);
            jbuf_kv_int(&jb, "onvifPort", cams[i].onvif_port, true);
            jbuf_kv_double(&jb, "rotationDegrees", cams[i].rotation_degrees, true);
            jbuf_kv_bool(&jb, "isMotionDetectionEnabled", cams[i].is_motion_detection_enabled, true);
            jbuf_kv_int(&jb, "motionSensitivity", cams[i].motion_sensitivity, true);
            jbuf_kv_bool(&jb, "isEnabled", cams[i].is_enabled, true);
            jbuf_kv_bool(&jb, "isLive", tel.is_live, true);
            jbuf_kv_bool(&jb, "isReconnecting", tel.is_reconnecting, true);
            jbuf_kv_int(&jb, "fps", tel.fps, true);
            jbuf_kv_int(&jb, "bitrateKbps", tel.bitrate_kbps, true);
            jbuf_kv_str(&jb, "resolution", tel.resolution, true);
            jbuf_kv_str(&jb, "codec", tel.codec[0] ? tel.codec : "H.264", true);
            bool is_hevc = false;
            rtsp_manager_get_hevc_info(srv->rtsp, cams[i].id, &is_hevc, NULL, NULL);
            uint8_t sps_p[16]; size_t sps_plen = sizeof(sps_p);
            char avc_prof[24] = "avc1.42c01f";
            if (is_hevc) {
                omni_strlcpy(avc_prof, "hvc1.1.6.L93.B0", sizeof(avc_prof));
            } else if (rtsp_manager_get_sps_pps(srv->rtsp, cams[i].id, sps_p, &sps_plen, NULL, NULL) && sps_plen >= 4) {
                snprintf(avc_prof, sizeof(avc_prof), "avc1.%02x%02x%02x", sps_p[1], sps_p[2], sps_p[3]);
            }
            jbuf_kv_str(&jb, "codecProfile", avc_prof, true);
            jbuf_kv_bool(&jb, "isRecording", rec, true);
            jbuf_kv_str(&jb, "errorMessage", tel.error_message, false);
            jbuf_append_raw(&jb, "}");
        }
        jbuf_append_raw(&jb, "]");
        send_json(&conn, 200, jb.data);
        jbuf_free(&jb);
        free(cams);
    }
    else if (strcmp(path, "/api/cameras") == 0 && strcmp(method, "POST") == 0) {
        CameraEntity cam;
        memset(&cam, 0, sizeof(cam));
        cam.is_enabled = true; cam.is_motion_detection_enabled = true;
        cam.motion_sensitivity = 65; cam.motion_cooldown_seconds = 10;
        cam.onvif_port = 80; cam.node_control_port = 8555;
        cam.transport = RTSP_TRANSPORT_AUTO;
        if (!json_get_string(body, "id", cam.id, sizeof(cam.id)) || !cam.id[0]) {
            omni_uuid_v4(cam.id);
        } else {
            /* Sanitize camera ID against path traversal (alphanumeric, '-', '_' only) */
            for (char *p = cam.id; *p; p++) {
                if (!isalnum((unsigned char)*p) && *p != '-' && *p != '_') *p = '_';
            }
            db_get_camera(srv->db, cam.id, &cam);
        }
        json_get_string(body, "name", cam.name, sizeof(cam.name));
        json_get_string(body, "rtspUrl", cam.rtsp_url, sizeof(cam.rtsp_url));
        json_get_string(body, "username", cam.username, sizeof(cam.username));
        json_get_string(body, "password", cam.password, sizeof(cam.password));
        json_get_string(body, "location", cam.location, sizeof(cam.location));
        int tmp = 0; if (json_get_int(body, "transport", &tmp)) cam.transport = (RtspTransport)tmp;
        json_get_int(body, "onvifPort", &cam.onvif_port);
        double rot = 0; if (json_get_double(body, "rotationDegrees", &rot)) cam.rotation_degrees = (float)rot;
        json_get_bool(body, "isMotionDetectionEnabled", &cam.is_motion_detection_enabled);
        json_get_int(body, "motionSensitivity", &cam.motion_sensitivity);
        json_get_bool(body, "isEnabled", &cam.is_enabled);
        if (!cam.name[0]) omni_strlcpy(cam.name, "IP Camera", sizeof(cam.name));
        db_upsert_camera(srv->db, &cam);
        rtsp_manager_sync_camera(srv->rtsp, &cam);
        JsonBuf jb; jbuf_init(&jb, 128);
        jbuf_append_raw(&jb, "{"); jbuf_kv_bool(&jb, "ok", true, true); jbuf_kv_str(&jb, "id", cam.id, false); jbuf_append_raw(&jb, "}");
        send_json(&conn, 200, jb.data); jbuf_free(&jb);
    }
    else if (strncmp(path, "/api/cameras/", 13) == 0) {
        const char *rest = path + 13;
        const char *slash = strchr(rest, '/');
        char cam_id[64] = {0};
        if (slash) { size_t l = (size_t)(slash - rest); if (l >= sizeof(cam_id)) l = sizeof(cam_id) - 1; memcpy(cam_id, rest, l); }
        else omni_strlcpy(cam_id, rest, sizeof(cam_id));

        if (!slash && strcmp(method, "DELETE") == 0) {
            recorder_stop(srv->recorder, cam_id);
            rtsp_manager_remove_camera(srv->rtsp, cam_id);
            db_delete_camera(srv->db, cam_id);
            send_json(&conn, 200, "{\"ok\":true}");
        } else if (slash && strcmp(slash, "/frame.jpg") == 0) {
            uint8_t *jpg = NULL; size_t jlen = 0;
            if (rtsp_manager_capture_jpeg(srv->rtsp, cam_id, &jpg, &jlen)) {
                send_http_response(&conn, 200, "OK", "image/jpeg", NULL, jpg, jlen);
                free(jpg);
            } else {
                send_http_response(&conn, 204, "No Content", "text/plain", NULL, NULL, 0);
            }
        } else if (slash && strcmp(slash, "/mjpeg") == 0) {
            if (spawn_detached_stream(srv, &conn, cam_id, NULL, false)) {
                return; /* ownership transferred to detached stream thread */
            }
            send_json(&conn, 503, "{\"error\":\"Too many streams\"}");
        } else if (slash && strcmp(slash, "/presets") == 0 && strcmp(method, "GET") == 0) {
            CameraEntity cam;
            if (!db_get_camera(srv->db, cam_id, &cam)) send_json(&conn, 404, "[]");
            else {
                OnvifPreset presets[OMNI_MAX_PRESETS];
                int pn = onvif_get_presets(&cam, presets, OMNI_MAX_PRESETS);
                JsonBuf jb; jbuf_init(&jb, 1024); jbuf_append_raw(&jb, "[");
                for (int i = 0; i < pn; i++) {
                    if (i > 0) jbuf_append_raw(&jb, ",");
                    jbuf_append_raw(&jb, "{");
                    jbuf_kv_str(&jb, "token", presets[i].token, true);
                    jbuf_kv_str(&jb, "name", presets[i].name, false);
                    jbuf_append_raw(&jb, "}");
                }
                jbuf_append_raw(&jb, "]");
                send_json(&conn, 200, jb.data); jbuf_free(&jb);
            }
        } else if (slash && strcmp(slash, "/ptz") == 0 && strcmp(method, "POST") == 0) {
            CameraEntity cam;
            if (!db_get_camera(srv->db, cam_id, &cam)) send_json(&conn, 404, "{\"ok\":false,\"error\":\"Not found\"}");
            else {
                char action[32] = "move", preset[64] = {0}, msg[256] = {0};
                double pan = 0, tilt = 0, zoom = 0;
                json_get_string(body, "action", action, sizeof(action));
                json_get_string(body, "presetToken", preset, sizeof(preset));
                json_get_double(body, "pan", &pan); json_get_double(body, "tilt", &tilt); json_get_double(body, "zoom", &zoom);
                bool ok = onvif_perform_ptz(&cam, action, (float)pan, (float)tilt, (float)zoom, preset, msg, sizeof(msg));
                JsonBuf jb; jbuf_init(&jb, 256);
                jbuf_append_raw(&jb, "{"); jbuf_kv_bool(&jb, "ok", ok, true); jbuf_kv_str(&jb, "message", msg, false); jbuf_append_raw(&jb, "}");
                send_json(&conn, 200, jb.data); jbuf_free(&jb);
            }
        } else if (slash && strcmp(slash, "/record/start") == 0 && strcmp(method, "POST") == 0) {
            bool ok = recorder_start(srv->recorder, cam_id, CLIP_TRIGGER_MANUAL, 0);
            send_json(&conn, 200, ok ? "{\"ok\":true,\"recording\":true}" : "{\"ok\":false}");
        } else if (slash && strcmp(slash, "/record/stop") == 0 && strcmp(method, "POST") == 0) {
            bool ok = recorder_stop(srv->recorder, cam_id);
            send_json(&conn, 200, ok ? "{\"ok\":true,\"recording\":false}" : "{\"ok\":false}");
        } else if (slash && strcmp(slash, "/snapshot") == 0 && strcmp(method, "POST") == 0) {
            uint8_t *jpg = NULL; size_t jlen = 0;
            if (rtsp_manager_capture_jpeg(srv->rtsp, cam_id, &jpg, &jlen)) {
                char ts[32], fpath[600];
                omni_format_filename_ts(omni_now_ms(), ts, sizeof(ts));
                snprintf(fpath, sizeof(fpath), "%s%cmanual_%s_%s.jpg", srv->db->snapshots_dir, OMNI_PATH_SEP, cam_id, ts);
                omni_file_write_all(fpath, jpg, jlen);
                free(jpg);
                send_json(&conn, 200, "{\"ok\":true}");
            } else send_json(&conn, 200, "{\"ok\":false,\"error\":\"No decoded frame available yet\"}");
        } else if (slash && strcmp(slash, "/node") == 0 && strcmp(method, "POST") == 0) {
            char cmd[64] = {0}, val[128] = {0}, msg[256] = {0};
            json_get_string(body, "command", cmd, sizeof(cmd));
            json_get_string(body, "value", val, sizeof(val));
            bool ok = srv->node ? camera_node_command(srv->node, cmd, val, msg, sizeof(msg)) : false;
            JsonBuf jb; jbuf_init(&jb, 256);
            jbuf_append_raw(&jb, "{"); jbuf_kv_bool(&jb, "ok", ok, true); jbuf_kv_str(&jb, "message", msg, false); jbuf_append_raw(&jb, "}");
            send_json(&conn, 200, jb.data); jbuf_free(&jb);
        } else send_json(&conn, 404, "{\"error\":\"Unknown camera route\"}");
    }
    else if (strcmp(path, "/api/clips") == 0 && strcmp(method, "GET") == 0) {
        RecordedClipEntity *clips = (RecordedClipEntity *)malloc(OMNI_MAX_CLIPS * sizeof(RecordedClipEntity));
        int n = clips ? db_get_clips(srv->db, NULL, clips, OMNI_MAX_CLIPS) : 0;
        JsonBuf jb; jbuf_init(&jb, 8192);
        jbuf_append_raw(&jb, "[");
        for (int i = 0; i < n; i++) {
            char surl[160]; snprintf(surl, sizeof(surl), "/api/clips/%s/stream", clips[i].id);
            if (i > 0) jbuf_append_raw(&jb, ",");
            jbuf_append_raw(&jb, "{");
            jbuf_kv_str(&jb, "id", clips[i].id, true);
            jbuf_kv_str(&jb, "cameraId", clips[i].camera_id, true);
            jbuf_kv_str(&jb, "cameraName", clips[i].camera_name, true);
            jbuf_kv_int(&jb, "timestamp", clips[i].timestamp_ms, true);
            jbuf_kv_int(&jb, "durationSeconds", clips[i].duration_seconds, true);
            jbuf_kv_double(&jb, "fileSizeMb", clips[i].file_size_mb, true);
            jbuf_kv_int(&jb, "triggerType", clips[i].trigger_type, true);
            jbuf_kv_int(&jb, "cloudSyncStatus", clips[i].cloud_sync_status, true);
            jbuf_kv_str(&jb, "cloudProvider", clips[i].cloud_provider, true);
            jbuf_kv_str(&jb, "cloudStorageUrl", clips[i].cloud_storage_url, true);
            jbuf_kv_str(&jb, "streamUrl", surl, false);
            jbuf_append_raw(&jb, "}");
        }
        jbuf_append_raw(&jb, "]");
        send_json(&conn, 200, jb.data); jbuf_free(&jb); free(clips);
    }
    else if (strcmp(path, "/api/timeline") == 0 && strcmp(method, "GET") == 0) {
        RecordedClipEntity *clips = (RecordedClipEntity *)malloc(OMNI_MAX_CLIPS * sizeof(RecordedClipEntity));
        int n = clips ? db_get_clips(srv->db, NULL, clips, OMNI_MAX_CLIPS) : 0;
        StorageTimeline tl; timeline_build(clips, n, NULL, 0, &tl);
        JsonBuf jb; jbuf_init(&jb, 8192);
        jbuf_append_raw(&jb, "{");
        jbuf_kv_int(&jb, "windowStartMs", tl.window_start_ms, true);
        jbuf_kv_int(&jb, "windowEndMs", tl.window_end_ms, true);
        jbuf_kv_int(&jb, "totalSpanMs", tl.total_span_ms, true);
        jbuf_kv_int(&jb, "totalFootageMs", tl.total_footage_ms, true);
        jbuf_append_raw(&jb, "\"segments\":[");
        for (int i = 0; i < tl.count; i++) {
            TimelineSegment *sg = &tl.segments[i];
            char surl[160]; snprintf(surl, sizeof(surl), "/api/clips/%s/stream", sg->clip.id);
            if (i > 0) jbuf_append_raw(&jb, ",");
            jbuf_append_raw(&jb, "{");
            jbuf_kv_int(&jb, "index", sg->index, true);
            jbuf_kv_str(&jb, "clipId", sg->clip.id, true);
            jbuf_kv_str(&jb, "cameraName", sg->clip.camera_name, true);
            jbuf_kv_int(&jb, "startMs", sg->start_ms, true);
            jbuf_kv_int(&jb, "endMs", sg->end_ms, true);
            jbuf_kv_int(&jb, "durationMs", sg->duration_ms, true);
            jbuf_kv_int(&jb, "triggerType", sg->clip.trigger_type, true);
            jbuf_kv_str(&jb, "streamUrl", surl, false);
            jbuf_append_raw(&jb, "}");
        }
        jbuf_append_raw(&jb, "]}");
        send_json(&conn, 200, jb.data); jbuf_free(&jb); timeline_free(&tl); free(clips);
    }
    else if (strncmp(path, "/api/clips/", 11) == 0) {
        const char *rest = path + 11;
        const char *slash = strchr(rest, '/');
        char clip_id[64] = {0};
        if (slash) { size_t l = (size_t)(slash - rest); if (l >= sizeof(clip_id)) l = sizeof(clip_id) - 1; memcpy(clip_id, rest, l); }
        else omni_strlcpy(clip_id, rest, sizeof(clip_id));
        RecordedClipEntity clip;
        if (!db_get_clip(srv->db, clip_id, &clip)) send_json(&conn, 404, "{\"error\":\"Clip not found\"}");
        else if (slash && strcmp(slash, "/stream") == 0) {
            char range[128] = {0}; extract_header(req, "Range", range, sizeof(range));
            bool dl = strstr(raw_path, "download=1") != NULL;
            stream_clip_file(&conn, clip.file_path, range, strcmp(method, "HEAD") == 0, dl, clip.id);
            break; /* stream_clip_file sends Connection: close */
        } else if (slash && strcmp(slash, "/upload") == 0 && strcmp(method, "POST") == 0) {
            clip.cloud_sync_status = CLOUD_SYNC_PENDING_UPLOAD;
            db_upsert_clip(srv->db, &clip);
            bool qok = srv->upload_queue ? storage_queue_enqueue(srv->upload_queue, clip.id) : false;
            send_json(&conn, 200, qok ? "{\"ok\":true,\"queued\":true}" : "{\"ok\":false}");
        } else if (!slash && strcmp(method, "DELETE") == 0) {
            omni_file_delete(clip.file_path); db_delete_clip(srv->db, clip_id);
            send_json(&conn, 200, "{\"ok\":true}");
        } else send_json(&conn, 404, "{\"error\":\"Unknown clip route\"}");
    }
    else if (strcmp(path, "/api/alerts") == 0 && strcmp(method, "GET") == 0) {
        MotionAlertEntity *alerts = (MotionAlertEntity *)malloc(100 * sizeof(MotionAlertEntity));
        int n = alerts ? db_get_alerts(srv->db, 100, alerts, 100) : 0;
        JsonBuf jb; jbuf_init(&jb, 4096); jbuf_append_raw(&jb, "[");
        for (int i = 0; i < n; i++) {
            if (i > 0) jbuf_append_raw(&jb, ",");
            jbuf_append_raw(&jb, "{");
            jbuf_kv_str(&jb, "id", alerts[i].id, true);
            jbuf_kv_str(&jb, "cameraName", alerts[i].camera_name, true);
            jbuf_kv_int(&jb, "timestamp", alerts[i].timestamp_ms, true);
            jbuf_kv_int(&jb, "motionLevel", alerts[i].motion_level, true);
            jbuf_kv_str(&jb, "description", alerts[i].description, true);
            jbuf_kv_bool(&jb, "isRead", alerts[i].is_read, false);
            jbuf_append_raw(&jb, "}");
        }
        jbuf_append_raw(&jb, "]");
        send_json(&conn, 200, jb.data); jbuf_free(&jb); free(alerts);
    }
    else if (strcmp(path, "/api/alerts/read-all") == 0 && strcmp(method, "POST") == 0) {
        db_mark_all_alerts_read(srv->db); send_json(&conn, 200, "{\"ok\":true}");
    }
    else if (strcmp(path, "/api/alerts") == 0 && strcmp(method, "DELETE") == 0) {
        db_clear_alerts(srv->db); send_json(&conn, 200, "{\"ok\":true}");
    }
    else if (strcmp(path, "/api/discovery/scan") == 0 && strcmp(method, "POST") == 0) {
        DiscoveredCamera *list = (DiscoveredCamera *)malloc(OMNI_MAX_DISCOVERED * sizeof(DiscoveredCamera));
        int n = list ? discovery_scan_network(srv->db, list, OMNI_MAX_DISCOVERED) : 0;
        JsonBuf jb; jbuf_init(&jb, 4096); jbuf_append_raw(&jb, "[");
        for (int i = 0; i < n; i++) {
            if (i > 0) jbuf_append_raw(&jb, ",");
            jbuf_append_raw(&jb, "{");
            jbuf_kv_str(&jb, "id", list[i].id, true);
            jbuf_kv_str(&jb, "name", list[i].name, true);
            jbuf_kv_str(&jb, "ipAddress", list[i].ip_address, true);
            jbuf_kv_int(&jb, "onvifPort", list[i].onvif_port, true);
            jbuf_kv_str(&jb, "suggestedRtspUrl", list[i].suggested_rtsp_url, true);
            jbuf_kv_str(&jb, "brandHint", list[i].brand_hint, false);
            jbuf_append_raw(&jb, "}");
        }
        jbuf_append_raw(&jb, "]");
        send_json(&conn, 200, jb.data); jbuf_free(&jb); free(list);
    }
    else if (strcmp(path, "/api/schedules") == 0 && strcmp(method, "GET") == 0) {
        RecordingScheduleEntity *scheds = (RecordingScheduleEntity *)malloc(OMNI_MAX_SCHEDULES * sizeof(RecordingScheduleEntity));
        int n = scheds ? db_get_schedules(srv->db, scheds, OMNI_MAX_SCHEDULES) : 0;
        JsonBuf jb; jbuf_init(&jb, 4096); jbuf_append_raw(&jb, "[");
        for (int i = 0; i < n; i++) {
            if (i > 0) jbuf_append_raw(&jb, ",");
            jbuf_append_raw(&jb, "{");
            jbuf_kv_str(&jb, "id", scheds[i].id, true);
            jbuf_kv_str(&jb, "name", scheds[i].name, true);
            jbuf_kv_str(&jb, "daysOfWeek", scheds[i].days_of_week, true);
            jbuf_kv_int(&jb, "startHour", scheds[i].start_hour, true);
            jbuf_kv_int(&jb, "startMinute", scheds[i].start_minute, true);
            jbuf_kv_int(&jb, "endHour", scheds[i].end_hour, true);
            jbuf_kv_int(&jb, "endMinute", scheds[i].end_minute, true);
            jbuf_kv_int(&jb, "mode", scheds[i].mode, false);
            jbuf_append_raw(&jb, "}");
        }
        jbuf_append_raw(&jb, "]");
        send_json(&conn, 200, jb.data); jbuf_free(&jb); free(scheds);
    }
    else if (strcmp(path, "/api/schedules") == 0 && strcmp(method, "POST") == 0) {
        RecordingScheduleEntity sc; memset(&sc, 0, sizeof(sc));
        sc.is_enabled = true; omni_strlcpy(sc.days_of_week, "MON,TUE,WED,THU,FRI,SAT,SUN", sizeof(sc.days_of_week));
        omni_strlcpy(sc.target_camera_ids, "ALL", sizeof(sc.target_camera_ids));
        if (!json_get_string(body, "id", sc.id, sizeof(sc.id)) || !sc.id[0]) omni_uuid_v4(sc.id);
        json_get_string(body, "name", sc.name, sizeof(sc.name));
        json_get_string(body, "daysOfWeek", sc.days_of_week, sizeof(sc.days_of_week));
        json_get_int(body, "startHour", &sc.start_hour); json_get_int(body, "startMinute", &sc.start_minute);
        json_get_int(body, "endHour", &sc.end_hour); json_get_int(body, "endMinute", &sc.end_minute);
        int m = 0; if (json_get_int(body, "mode", &m)) sc.mode = (RecordingMode)m;
        db_upsert_schedule(srv->db, &sc);
        send_json(&conn, 200, "{\"ok\":true}");
    }
    else if (strncmp(path, "/api/schedules/", 15) == 0 && strcmp(method, "DELETE") == 0) {
        db_delete_schedule(srv->db, path + 15); send_json(&conn, 200, "{\"ok\":true}");
    }
    else if (strcmp(path, "/api/storage") == 0 && strcmp(method, "GET") == 0) {
        CloudConfigEntity cc; db_get_cloud_config(srv->db, &cc);
        JsonBuf jb; jbuf_init(&jb, 2048); jbuf_append_raw(&jb, "{");
        jbuf_kv_int(&jb, "provider", cc.provider, true);
        jbuf_kv_str(&jb, "endpointUrl", cc.endpoint_url, true);
        jbuf_kv_str(&jb, "apiKeyOrToken", cc.api_key_or_token, true);
        jbuf_kv_str(&jb, "customFolderPath", cc.custom_folder_path, true);
        jbuf_kv_bool(&jb, "autoSaveToDeviceFolder", cc.auto_save_to_device_folder, true);
        jbuf_kv_str(&jb, "s3Endpoint", cc.s3_endpoint, true);
        jbuf_kv_str(&jb, "s3Region", cc.s3_region, true);
        jbuf_kv_str(&jb, "s3Bucket", cc.s3_bucket, true);
        jbuf_kv_str(&jb, "s3AccessKey", cc.s3_access_key, true);
        jbuf_kv_str(&jb, "webdavUsername", cc.webdav_username, true);
        jbuf_kv_str(&jb, "smbHost", cc.smb_host, true);
        jbuf_kv_int(&jb, "smbPort", cc.smb_port, true);
        jbuf_kv_str(&jb, "smbShare", cc.smb_share, true);
        jbuf_kv_str(&jb, "smbSubfolder", cc.smb_subfolder, true);
        jbuf_kv_str(&jb, "smbUsername", cc.smb_username, true);
        jbuf_kv_str(&jb, "nasHost", cc.nas_host, true);
        jbuf_kv_int(&jb, "nasPort", cc.nas_port, true);
        jbuf_kv_int(&jb, "nasSubProtocol", cc.nas_sub_protocol, true);
        jbuf_kv_str(&jb, "nasRemotePath", cc.nas_remote_path, true);
        jbuf_kv_str(&jb, "nasUsername", cc.nas_username, true);
        jbuf_kv_str(&jb, "customHeaderName", cc.custom_header_name, true);
        jbuf_kv_str(&jb, "customHeaderValue", cc.custom_header_value, true);
        jbuf_kv_int(&jb, "folderLayout", cc.folder_layout, true);
        jbuf_kv_bool(&jb, "autoSyncRecordings", cc.auto_sync_recordings, true);
        jbuf_kv_bool(&jb, "deleteLocalAfterUpload", cc.delete_local_after_upload, true);
        jbuf_kv_bool(&jb, "retentionEnabled", cc.retention_enabled, true);
        jbuf_kv_int(&jb, "retentionDays", cc.retention_days, true);
        jbuf_kv_int(&jb, "retentionHours", cc.retention_hours, true);
        jbuf_kv_int(&jb, "retentionMinutes", cc.retention_minutes, true);
        jbuf_kv_int(&jb, "minFreeSpaceMb", cc.min_free_space_mb, true);
        jbuf_kv_int(&jb, "uploadRetries", cc.upload_retries, true);
        jbuf_kv_int(&jb, "chunkDurationHours", cc.chunk_duration_hours, true);
        jbuf_kv_int(&jb, "chunkDurationMinutes", cc.chunk_duration_minutes, false);
        jbuf_append_raw(&jb, "}");
        send_json(&conn, 200, jb.data); jbuf_free(&jb);
    }
    else if (strcmp(path, "/api/storage") == 0 && strcmp(method, "POST") == 0) {
        CloudConfigEntity cc; db_get_cloud_config(srv->db, &cc);
        int tmp = 0; if (json_get_int(body, "provider", &tmp)) cc.provider = (CloudProviderType)tmp;
        json_get_string(body, "endpointUrl", cc.endpoint_url, sizeof(cc.endpoint_url));
        json_get_string(body, "apiKeyOrToken", cc.api_key_or_token, sizeof(cc.api_key_or_token));
        json_get_string(body, "customFolderPath", cc.custom_folder_path, sizeof(cc.custom_folder_path));
        json_get_bool(body, "autoSaveToDeviceFolder", &cc.auto_save_to_device_folder);
        json_get_string(body, "s3Endpoint", cc.s3_endpoint, sizeof(cc.s3_endpoint));
        json_get_string(body, "s3Region", cc.s3_region, sizeof(cc.s3_region));
        json_get_string(body, "s3Bucket", cc.s3_bucket, sizeof(cc.s3_bucket));
        json_get_string(body, "s3AccessKey", cc.s3_access_key, sizeof(cc.s3_access_key));
        char sec[256] = {0};
        if (json_get_string(body, "s3SecretKey", sec, sizeof(sec)) && sec[0]) omni_strlcpy(cc.s3_secret_key, sec, sizeof(cc.s3_secret_key));
        json_get_string(body, "webdavUsername", cc.webdav_username, sizeof(cc.webdav_username));
        if (json_get_string(body, "webdavPassword", sec, sizeof(sec)) && sec[0]) omni_strlcpy(cc.webdav_password, sec, sizeof(cc.webdav_password));
        json_get_string(body, "smbHost", cc.smb_host, sizeof(cc.smb_host));
        json_get_int(body, "smbPort", &cc.smb_port);
        json_get_string(body, "smbShare", cc.smb_share, sizeof(cc.smb_share));
        json_get_string(body, "smbSubfolder", cc.smb_subfolder, sizeof(cc.smb_subfolder));
        json_get_string(body, "smbUsername", cc.smb_username, sizeof(cc.smb_username));
        if (json_get_string(body, "smbPassword", sec, sizeof(sec)) && sec[0]) omni_strlcpy(cc.smb_password, sec, sizeof(cc.smb_password));
        json_get_string(body, "nasHost", cc.nas_host, sizeof(cc.nas_host));
        json_get_int(body, "nasPort", &cc.nas_port);
        if (json_get_int(body, "nasSubProtocol", &tmp)) cc.nas_sub_protocol = (NasSubProtocol)tmp;
        json_get_string(body, "nasRemotePath", cc.nas_remote_path, sizeof(cc.nas_remote_path));
        json_get_string(body, "nasUsername", cc.nas_username, sizeof(cc.nas_username));
        if (json_get_string(body, "nasPassword", sec, sizeof(sec)) && sec[0]) omni_strlcpy(cc.nas_password, sec, sizeof(cc.nas_password));
        json_get_string(body, "customHeaderName", cc.custom_header_name, sizeof(cc.custom_header_name));
        json_get_string(body, "customHeaderValue", cc.custom_header_value, sizeof(cc.custom_header_value));
        if (json_get_int(body, "folderLayout", &tmp)) cc.folder_layout = (RemoteFolderLayout)tmp;
        json_get_bool(body, "autoSyncRecordings", &cc.auto_sync_recordings);
        json_get_bool(body, "deleteLocalAfterUpload", &cc.delete_local_after_upload);
        json_get_bool(body, "retentionEnabled", &cc.retention_enabled);
        json_get_int(body, "retentionDays", &cc.retention_days);
        json_get_int(body, "retentionHours", &cc.retention_hours);
        json_get_int(body, "retentionMinutes", &cc.retention_minutes);
        json_get_int(body, "minFreeSpaceMb", &cc.min_free_space_mb);
        json_get_int(body, "uploadRetries", &cc.upload_retries);
        json_get_int(body, "chunkDurationHours", &cc.chunk_duration_hours);
        json_get_int(body, "chunkDurationMinutes", &cc.chunk_duration_minutes);
        db_set_cloud_config(srv->db, &cc);
        send_json(&conn, 200, "{\"ok\":true}");
    }
    else if (strcmp(path, "/api/storage/discover") == 0 && strcmp(method, "POST") == 0) {
        DiscoveredStorageEndpoint eps[32];
        int n = storage_discover_lan_endpoints(eps, 32);
        JsonBuf jb; jbuf_init(&jb, 2048); jbuf_append_raw(&jb, "[");
        for (int i = 0; i < n; i++) {
            if (i > 0) jbuf_append_raw(&jb, ",");
            jbuf_append_raw(&jb, "{");
            jbuf_kv_str(&jb, "host", eps[i].host, true);
            jbuf_kv_int(&jb, "port", eps[i].port, true);
            jbuf_kv_int(&jb, "serviceType", eps[i].service_type, true);
            jbuf_kv_int(&jb, "subProtocol", eps[i].sub_protocol, true);
            jbuf_kv_str(&jb, "label", eps[i].label, true);
            jbuf_kv_int(&jb, "latencyMs", eps[i].latency_ms, false);
            jbuf_append_raw(&jb, "}");
        }
        jbuf_append_raw(&jb, "]");
        send_json(&conn, 200, jb.data); jbuf_free(&jb);
    }
    else if (strcmp(path, "/api/storage/test") == 0 && strcmp(method, "POST") == 0) {
        CloudConfigEntity cc; db_get_cloud_config(srv->db, &cc);
        StorageConnectionTestResult tr = storage_test_connection(&cc);
        JsonBuf jb; jbuf_init(&jb, 512); jbuf_append_raw(&jb, "{");
        jbuf_kv_bool(&jb, "success", tr.success, true);
        jbuf_kv_str(&jb, "protocol", tr.protocol_label, true);
        jbuf_kv_str(&jb, "summary", tr.summary, false);
        jbuf_append_raw(&jb, "}");
        send_json(&conn, 200, jb.data); jbuf_free(&jb);
    }
    else if (strcmp(path, "/api/fs/list") == 0 && strcmp(method, "POST") == 0) {
        char req_dir[512] = {0};
        json_get_string(body, "path", req_dir, sizeof(req_dir));
        if (!req_dir[0]) omni_get_default_home_dir(req_dir, sizeof(req_dir));
        char (*dirs)[256] = (char (*)[256])calloc(128, 256);
        int n = dirs ? omni_list_subdirs(req_dir, dirs, 128) : 0;
        JsonBuf jb; jbuf_init(&jb, 4096); jbuf_append_raw(&jb, "{");
        jbuf_kv_str(&jb, "path", req_dir, true);
        jbuf_kv_str(&jb, "sep", OMNI_PATH_SEP == '\\' ? "\\" : "/", true);
        jbuf_append_raw(&jb, "\"dirs\":[");
        for (int i = 0; i < n; i++) {
            if (i > 0) jbuf_append_raw(&jb, ",");
            jbuf_append_str(&jb, dirs[i]);
        }
        jbuf_append_raw(&jb, "]}");
        send_json(&conn, 200, jb.data); jbuf_free(&jb); free(dirs);
    }
    else if (strcmp(path, "/api/fs/mkdir") == 0 && strcmp(method, "POST") == 0) {
        char new_dir[512] = {0};
        json_get_string(body, "path", new_dir, sizeof(new_dir));
        bool ok = new_dir[0] ? omni_mkdir_p(new_dir) : false;
        send_json(&conn, 200, ok ? "{\"ok\":true}" : "{\"ok\":false}");
    }
    else if (strcmp(path, "/api/storage/prune") == 0 && strcmp(method, "POST") == 0) {
        CloudConfigEntity cc; db_get_cloud_config(srv->db, &cc);
        char out[64]; snprintf(out, sizeof(out), "{\"ok\":true,\"deleted\":%d}", retention_prune_clips(srv->db, &cc));
        send_json(&conn, 200, out);
    }
    else if (strcmp(path, "/api/node") == 0 && strcmp(method, "GET") == 0) {
        CameraNodeConfig nc; db_get_node_config(srv->db, &nc);
        JsonBuf jb; jbuf_init(&jb, 512); jbuf_append_raw(&jb, "{");
        jbuf_kv_str(&jb, "nodeName", nc.node_name, true);
        jbuf_kv_int(&jb, "rtspPort", nc.rtsp_port, true);
        jbuf_kv_int(&jb, "controlPort", nc.control_port, true);
        jbuf_kv_str(&jb, "streamPath", nc.stream_path, true);
        jbuf_kv_bool(&jb, "isRunning", srv->node ? srv->node->started : false, false);
        jbuf_append_raw(&jb, "}");
        send_json(&conn, 200, jb.data); jbuf_free(&jb);
    }
    else if (strcmp(path, "/api/node/start") == 0 && strcmp(method, "POST") == 0) {
        bool ok = srv->node ? camera_node_start(srv->node) : false;
        if (ok) {
            CameraNodeConfig nc; db_get_node_config(srv->db, &nc);
            nc.role = NODE_ROLE_HYBRID_MASTER_NODE;
            db_set_node_config(srv->db, &nc);
        }
        send_json(&conn, 200, ok ? "{\"ok\":true}" : "{\"ok\":false}");
    }
    else if (strcmp(path, "/api/node/stop") == 0 && strcmp(method, "POST") == 0) {
        if (srv->node) camera_node_stop(srv->node);
        CameraNodeConfig nc; db_get_node_config(srv->db, &nc);
        nc.role = NODE_ROLE_MASTER_NVR;
        db_set_node_config(srv->db, &nc);
        send_json(&conn, 200, "{\"ok\":true}");
    }
    else if (strcmp(path, "/api/hub") == 0 && strcmp(method, "GET") == 0) {
        RemoteHubConfig hc; db_get_hub_config(srv->db, &hc);
        JsonBuf jb; jbuf_init(&jb, 512); jbuf_append_raw(&jb, "{");
        jbuf_kv_str(&jb, "username", hc.username, true);
        jbuf_kv_int(&jb, "port", hc.port, true);
        jbuf_kv_int(&jb, "accessScope", hc.access_scope, true);
        jbuf_kv_bool(&jb, "allowRemoteControl", hc.allow_remote_control, true);
        jbuf_kv_bool(&jb, "apiKeyEnabled", hc.api_key_enabled, true);
        jbuf_kv_bool(&jb, "autostartEnabled", omni_autostart_is_enabled(), true);
        jbuf_kv_str(&jb, "externalUrl", hc.external_url, true);
        jbuf_kv_str(&jb, "locale", hc.locale, false);
        jbuf_append_raw(&jb, "}");
        send_json(&conn, 200, jb.data); jbuf_free(&jb);
    }
    else if (strcmp(path, "/api/hub") == 0 && strcmp(method, "POST") == 0) {
        RemoteHubConfig hc; db_get_hub_config(srv->db, &hc);
        char new_pass[128] = {0}, new_key[128] = {0};
        json_get_string(body, "locale", hc.locale, sizeof(hc.locale));
        json_get_string(body, "externalUrl", hc.external_url, sizeof(hc.external_url));
        int tmp = 0; if (json_get_int(body, "accessScope", &tmp)) hc.access_scope = (HubAccessScope)tmp;
        json_get_bool(body, "allowRemoteControl", &hc.allow_remote_control);
        json_get_bool(body, "apiKeyEnabled", &hc.api_key_enabled);
        bool autostart = false;
        if (json_get_bool(body, "autostartEnabled", &autostart)) {
            omni_autostart_set(autostart, srv->db->data_dir, hc.port);
        }
        if (json_get_string(body, "newPassword", new_pass, sizeof(new_pass)) && new_pass[0]) {
            db_set_hub_password(&hc, new_pass);
        }
        if (json_get_string(body, "newApiKey", new_key, sizeof(new_key)) && new_key[0]) {
            omni_sha256_hex((const uint8_t *)new_key, strlen(new_key), hc.api_key_sha256_hex);
            hc.api_key_enabled = true;
        }
        db_set_hub_config(srv->db, &hc);
        send_json(&conn, 200, "{\"ok\":true}");
    }
    else if (strcmp(path, "/api/dock") == 0 && strcmp(method, "GET") == 0) {
        DesktopDockConfig dc; db_get_dock_config(srv->db, &dc);
        JsonBuf jb; jbuf_init(&jb, 512); jbuf_append_raw(&jb, "{");
        jbuf_kv_bool(&jb, "enabled", dc.enabled, true);
        jbuf_kv_bool(&jb, "running", srv->dock ? desktop_dock_is_running(srv->dock) : false, true);
        jbuf_kv_bool(&jb, "supported", desktop_dock_is_supported(), true);
        jbuf_kv_int(&jb, "edge", dc.edge, true);
        jbuf_kv_int(&jb, "widthPx", dc.width_px, true);
        jbuf_kv_bool(&jb, "alwaysOnTop", dc.always_on_top, true);
        jbuf_kv_bool(&jb, "reserveWorkarea", dc.reserve_workarea, true);
        jbuf_kv_int(&jb, "monitorIndex", dc.monitor_index, true);
        jbuf_kv_str(&jb, "platformNote", desktop_dock_platform_note(), false);
        jbuf_append_raw(&jb, "}");
        send_json(&conn, 200, jb.data); jbuf_free(&jb);
    }
    else if (strcmp(path, "/api/dock") == 0 && strcmp(method, "POST") == 0) {
        DesktopDockConfig dc; db_get_dock_config(srv->db, &dc);
        json_get_bool(body, "enabled", &dc.enabled);
        json_get_int(body, "edge", &dc.edge);
        json_get_int(body, "widthPx", &dc.width_px);
        json_get_bool(body, "alwaysOnTop", &dc.always_on_top);
        json_get_bool(body, "reserveWorkarea", &dc.reserve_workarea);
        json_get_int(body, "monitorIndex", &dc.monitor_index);
        if (dc.monitor_index < 0 || dc.monitor_index > 7) dc.monitor_index = 0;
        if (dc.edge < 0 || dc.edge > 3) dc.edge = 0;
        if (dc.width_px < 140) dc.width_px = 140;
        if (dc.width_px > 800) dc.width_px = 800;
        db_set_dock_config(srv->db, &dc);
        if (srv->dock) {
            if (dc.enabled) desktop_dock_start(srv->dock, &dc);
            else desktop_dock_stop(srv->dock);
        }
        JsonBuf jb; jbuf_init(&jb, 256); jbuf_append_raw(&jb, "{");
        jbuf_kv_bool(&jb, "ok", true, true);
        jbuf_kv_bool(&jb, "running", srv->dock ? desktop_dock_is_running(srv->dock) : false, true);
        jbuf_kv_str(&jb, "platformNote", desktop_dock_platform_note(), false);
        jbuf_append_raw(&jb, "}");
        send_json(&conn, 200, jb.data); jbuf_free(&jb);
    }
    else if (strcmp(path, "/api/shop-mode") == 0 && strcmp(method, "POST") == 0) {
        /* 1-click Shop Mode: 7-day rolling retention, 5-min chunks, continuous recording on all cameras */
        CloudConfigEntity cc; db_get_cloud_config(srv->db, &cc);
        cc.chunk_duration_hours = 0; cc.chunk_duration_minutes = 5;
        cc.retention_enabled = true; cc.retention_days = 7; cc.retention_hours = 0; cc.retention_minutes = 0;
        cc.min_free_space_mb = 1024;
        db_set_cloud_config(srv->db, &cc);
        CameraEntity *cams = (CameraEntity *)malloc(OMNI_MAX_CAMERAS * sizeof(CameraEntity));
        int cn = cams ? db_get_cameras(srv->db, cams, OMNI_MAX_CAMERAS) : 0;
        int started = 0;
        for (int i = 0; i < cn; i++) {
            if (cams[i].is_enabled && !recorder_is_recording(srv->recorder, cams[i].id)) {
                if (recorder_start(srv->recorder, cams[i].id, CLIP_TRIGGER_MANUAL, 0)) started++;
            }
        }
        free(cams);
        char out[128];
        snprintf(out, sizeof(out), "{\"ok\":true,\"started\":%d,\"total\":%d}", started, cn);
        send_json(&conn, 200, out);
    }
    else if (strcmp(path, "/api/qr.svg") == 0 && strcmp(method, "GET") == 0) {
        char text[256] = {0};
        const char *q = strstr(raw_path, "text=");
        if (q) {
            q += 5;
            size_t di = 0;
            while (*q && *q != '&' && di + 1 < sizeof(text)) {
                if (*q == '%' && isxdigit((unsigned char)q[1]) && isxdigit((unsigned char)q[2])) {
                    char hx[3] = { q[1], q[2], 0 };
                    text[di++] = (char)strtol(hx, NULL, 16);
                    q += 3;
                } else if (*q == '+') { text[di++] = ' '; q++; }
                else { text[di++] = *q++; }
            }
            text[di] = '\0';
        }
        if (!text[0]) {
            NetworkEndpoint eps[OMNI_MAX_ENDPOINTS];
            int ep_n = omni_enumerate_endpoints(hcfg.port, hcfg.external_url, eps, OMNI_MAX_ENDPOINTS);
            if (ep_n > 0) {
                int pick = 0;
                for (int i = 0; i < ep_n; i++) if (eps[i].kind == ENDPOINT_WIFI_LAN) { pick = i; break; }
                omni_strlcpy(text, eps[pick].url, sizeof(text));
            }
            else snprintf(text, sizeof(text), "http://127.0.0.1:%d", hcfg.port);
        }
        size_t slen = 0;
        char *svg = omni_qr_generate_svg(text, &slen);
        if (svg) {
            send_http_response(&conn, 200, "OK", "image/svg+xml", "Cache-Control: no-store\r\n", svg, slen);
            free(svg);
        } else {
            send_json(&conn, 400, "{\"error\":\"QR failed\"}");
        }
    }
    else if (strcmp(path, "/api/logs") == 0 && strcmp(method, "GET") == 0) {
        char (*lines)[OMNI_LOG_LINE_MAX] = (char (*)[OMNI_LOG_LINE_MAX])malloc(OMNI_LOG_RING_CAP * OMNI_LOG_LINE_MAX);
        int n = lines ? omni_log_get_lines(lines, OMNI_LOG_RING_CAP) : 0;
        JsonBuf jb; jbuf_init(&jb, 4096);
        jbuf_append_raw(&jb, "{\"lines\":[");
        for (int i = 0; i < n; i++) {
            if (i > 0) jbuf_append_raw(&jb, ",");
            jbuf_append_str(&jb, lines[i]);
        }
        jbuf_append_raw(&jb, "]}");
        send_json(&conn, 200, jb.data);
        jbuf_free(&jb);
        free(lines);
    }
    else if (strcmp(path, "/api/logs/clear") == 0 && strcmp(method, "POST") == 0) {
        omni_log_clear();
        omni_log("SYS", "Console cleared");
        send_json(&conn, 200, "{\"ok\":true}");
    }
    else if (strcmp(path, "/api/shutdown") == 0 && strcmp(method, "POST") == 0) {
        send_json(&conn, 200, "{\"ok\":true,\"message\":\"Flushing fMP4 writers and shutting down...\"}");
        srv->shutdown_requested = true;
    }
    else {
        send_json(&conn, 404, "{\"error\":\"Not found\"}");
    }

    if (client_wants_close || srv->shutdown_requested) break;
    } /* end HTTP/1.1 keep-alive loop */

ka_done:
cleanup:
#ifdef OMNI_HAVE_OPENSSL
    if (conn.ssl) { SSL_shutdown(conn.ssl); SSL_free(conn.ssl); }
#endif
    omni_socket_close(s);
    omni_mutex_lock(&srv->lock);
    srv->active_connections--;
    omni_mutex_unlock(&srv->lock);
}

/* Bounded worker pool thread (zero-CPU idle wait + per-worker reusable 32KB request buffer) */
static void *hub_pool_worker(void *arg) {
    RemoteHubServer *srv = (RemoteHubServer *)arg;
    char *req_buf = (char *)malloc(32768);
    for (;;) {
        HubQueuedJob job;
        omni_mutex_lock(&srv->lock);
        while (srv->running && srv->q_count == 0) {
            omni_cond_wait(&srv->q_cond, &srv->lock);
        }
        if (!srv->running && srv->q_count == 0) {
            omni_mutex_unlock(&srv->lock);
            break;
        }
        job = srv->job_queue[srv->q_head];
        srv->q_head = (srv->q_head + 1) % HUB_POOL_QUEUE_CAP;
        srv->q_count--;
        omni_mutex_unlock(&srv->lock);

        handle_client_connection(srv, job.sock, job.client_ip, req_buf);
    }
    free(req_buf);
    return NULL;
}

static void *hub_accept_worker(void *arg) {
    RemoteHubServer *srv = (RemoteHubServer *)arg;
    while (srv->running) {
        struct sockaddr_in cli;
        socklen_t clen = sizeof(cli);
        omni_socket_t s = accept(srv->listen_sock, (struct sockaddr *)&cli, &clen);
        if (s == OMNI_INVALID_SOCKET) { if (!srv->running) break; omni_sleep_ms(20); continue; }

        omni_socket_tune_low_latency(s, 0, 262144);
        char ip[64];
        inet_ntop(AF_INET, &cli.sin_addr, ip, sizeof(ip));

        omni_mutex_lock(&srv->lock);
        if (srv->q_count < HUB_POOL_QUEUE_CAP) {
            srv->job_queue[srv->q_tail].sock = s;
            omni_strlcpy(srv->job_queue[srv->q_tail].client_ip, ip, sizeof(srv->job_queue[srv->q_tail].client_ip));
            srv->q_tail = (srv->q_tail + 1) % HUB_POOL_QUEUE_CAP;
            srv->q_count++;
            omni_cond_signal(&srv->q_cond);
            omni_mutex_unlock(&srv->lock);
        } else {
            omni_mutex_unlock(&srv->lock);
            omni_socket_close(s); /* queue full backpressure */
        }
    }
    return NULL;
}

void hub_server_init(RemoteHubServer *srv, OmniDatabase *db, RtspStreamManager *rtsp,
                     RecordingManager *recorder, MotionEngine *motion,
                     CameraNodeServer *node, StorageUploadQueue *upload_queue) {
    memset(srv, 0, sizeof(*srv));
    srv->db = db; srv->rtsp = rtsp; srv->recorder = recorder;
    srv->motion = motion; srv->node = node; srv->upload_queue = upload_queue;
    srv->listen_sock = OMNI_INVALID_SOCKET;
    omni_mutex_init(&srv->lock);
    omni_cond_init(&srv->q_cond);
}

bool hub_server_enable_tls(RemoteHubServer *srv, const char *cert_file, const char *key_file) {
#ifdef OMNI_HAVE_OPENSSL
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return false;
    if (SSL_CTX_use_certificate_file(ctx, cert_file, SSL_FILETYPE_PEM) <= 0 ||
        SSL_CTX_use_PrivateKey_file(ctx, key_file, SSL_FILETYPE_PEM) <= 0) {
        SSL_CTX_free(ctx);
        return false;
    }
    srv->ssl_ctx = ctx;
    srv->tls_enabled = true;
    return true;
#else
    (void)srv; (void)cert_file; (void)key_file;
    return false;
#endif
}

void hub_server_destroy(RemoteHubServer *srv) {
    hub_server_stop(srv);
#ifdef OMNI_HAVE_OPENSSL
    if (srv->ssl_ctx) { SSL_CTX_free(srv->ssl_ctx); srv->ssl_ctx = NULL; }
#endif
    omni_cond_destroy(&srv->q_cond);
    omni_mutex_destroy(&srv->lock);
}

bool hub_server_start(RemoteHubServer *srv) {
    if (srv->started) return true;
    RemoteHubConfig cfg; db_get_hub_config(srv->db, &cfg);
    int port = cfg.port > 0 ? cfg.port : 8088;
    srv->listen_sock = omni_tcp_listen("0.0.0.0", port, 64);
    if (srv->listen_sock == OMNI_INVALID_SOCKET) return false;
    srv->running = true;
    srv->started_at_ms = omni_now_ms();
    srv->pool_started = 0;
    for (int i = 0; i < HUB_POOL_WORKERS; i++) {
        if (omni_thread_create(&srv->pool_threads[srv->pool_started], hub_pool_worker, srv)) {
            srv->pool_started++;
        }
    }
    omni_thread_create(&srv->accept_thread, hub_accept_worker, srv);
    srv->started = true;
    return true;
}

void hub_server_stop(RemoteHubServer *srv) {
    if (!srv->started) return;
    omni_mutex_lock(&srv->lock);
    srv->running = false;
    omni_cond_broadcast(&srv->q_cond);
    omni_mutex_unlock(&srv->lock);
    omni_socket_close(srv->listen_sock);
    srv->listen_sock = OMNI_INVALID_SOCKET;
    omni_thread_join(srv->accept_thread);
    for (int i = 0; i < srv->pool_started; i++) omni_thread_join(srv->pool_threads[i]);
    srv->pool_started = 0;
    while (srv->q_count > 0) {
        omni_socket_close(srv->job_queue[srv->q_head].sock);
        srv->q_head = (srv->q_head + 1) % HUB_POOL_QUEUE_CAP;
        srv->q_count--;
    }
    srv->started = false;
}
