#include "camera_node.h"
#include "crypto.h"
#include "json_util.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <sys/select.h>
#include <sys/time.h>
#endif

#ifdef OMNI_HAVE_FFMPEG
#include <libavformat/avformat.h>
#include <libavdevice/avdevice.h>
#include <libavcodec/avcodec.h>
#include <libswscale/swscale.h>
#endif

NodeThermalDecision node_evaluate_thermal(float temp_c, int battery_pct, bool is_charging,
                                          int base_w, int base_h, int base_fps, int base_kbps,
                                          bool guard_enabled) {
    NodeThermalDecision d;
    d.level = THERMAL_NORMAL;
    d.target_width = base_w;
    d.target_height = base_h;
    d.target_fps = base_fps;
    d.target_bitrate_kbps = base_kbps;
    d.low_battery_warning = (!is_charging && battery_pct >= 1 && battery_pct <= 20);

    if (!guard_enabled || temp_c <= 0.0f) return d;

    if (temp_c >= 48.0f) {
        d.level = THERMAL_CRITICAL_PROTECT;
        d.target_width = base_w < 854 ? base_w : 854;
        d.target_height = base_h < 480 ? base_h : 480;
        d.target_fps = base_fps < 6 ? base_fps : 6;
        d.target_bitrate_kbps = base_kbps < 350 ? base_kbps : 350;
    } else if (temp_c >= 44.0f) {
        d.level = THERMAL_HOT_ECO_SAVING;
        d.target_width = base_w < 854 ? base_w : 854;
        d.target_height = base_h < 480 ? base_h : 480;
        d.target_fps = base_fps < 10 ? base_fps : 10;
        d.target_bitrate_kbps = base_kbps < 550 ? base_kbps : 550;
    } else if (temp_c >= 40.0f) {
        d.level = THERMAL_WARM_THROTTLED;
        d.target_width = base_w < 1280 ? base_w : 1280;
        d.target_height = base_h < 720 ? base_h : 720;
        d.target_fps = base_fps < 15 ? base_fps : 15;
        d.target_bitrate_kbps = base_kbps < 1000 ? base_kbps : 1000;
    }
    return d;
}

typedef struct {
    CameraNodeServer *srv;
    omni_socket_t client;
} NodeClientArg;

static bool check_rtsp_basic_auth(const CameraNodeConfig *cfg, const char *req) {
    if (!cfg->require_auth || !cfg->pin_code[0]) return true;
    const char *ah = omni_strcasestr(req, "Authorization: Basic ");
    if (!ah) return false;
    ah += 21;
    char b64[256] = {0};
    size_t i = 0;
    while (ah[i] && ah[i] != '\r' && ah[i] != '\n' && i + 1 < sizeof(b64)) { b64[i] = ah[i]; i++; }
    uint8_t dec[256] = {0};
    size_t dlen = omni_base64_decode(b64, dec, sizeof(dec) - 1);
    dec[dlen] = '\0';
    char expected[256];
    snprintf(expected, sizeof(expected), "%s:%s", cfg->username, cfg->pin_code);
    return strcmp((char *)dec, expected) == 0;
}

/* Send one H.264 NALU over RTP/AVP/TCP (uses FU-A fragmentation when > 1400 bytes) */
static bool send_rtp_nalu_tcp(omni_socket_t sock, const uint8_t *nalu, size_t len,
                              uint16_t *seq, uint32_t ts) {
    if (len >= 4 && nalu[0] == 0 && nalu[1] == 0 && nalu[2] == 0 && nalu[3] == 1) { nalu += 4; len -= 4; }
    else if (len >= 3 && nalu[0] == 0 && nalu[1] == 0 && nalu[2] == 1) { nalu += 3; len -= 3; }
    if (len == 0) return true;

    const size_t MTU = 1380;
    if (len <= MTU) {
        uint8_t pkt[4 + 12 + 1400];
        size_t rtp_len = 12 + len;
        pkt[0] = '$'; pkt[1] = 0;
        pkt[2] = (uint8_t)(rtp_len >> 8); pkt[3] = (uint8_t)(rtp_len & 0xFF);
        pkt[4] = 0x80; pkt[5] = 96 | 0x80;
        pkt[6] = (uint8_t)(*seq >> 8); pkt[7] = (uint8_t)(*seq & 0xFF); (*seq)++;
        pkt[8] = (uint8_t)(ts >> 24); pkt[9] = (uint8_t)(ts >> 16);
        pkt[10] = (uint8_t)(ts >> 8); pkt[11] = (uint8_t)(ts);
        pkt[12] = 0x11; pkt[13] = 0x22; pkt[14] = 0x33; pkt[15] = 0x44;
        memcpy(pkt + 16, nalu, len);
        return omni_socket_send_all(sock, pkt, 4 + rtp_len) >= 0;
    }

    uint8_t nri = nalu[0] & 0xE0;
    uint8_t ntype = nalu[0] & 0x1F;
    const uint8_t *p = nalu + 1;
    size_t rem = len - 1;
    bool first = true;
    while (rem > 0) {
        size_t chunk = rem > MTU ? MTU : rem;
        bool last = (chunk == rem);
        uint8_t pkt[4 + 12 + 2 + 1400];
        size_t rtp_len = 12 + 2 + chunk;
        pkt[0] = '$'; pkt[1] = 0;
        pkt[2] = (uint8_t)(rtp_len >> 8); pkt[3] = (uint8_t)(rtp_len & 0xFF);
        pkt[4] = 0x80; pkt[5] = (uint8_t)(96 | (last ? 0x80 : 0));
        pkt[6] = (uint8_t)(*seq >> 8); pkt[7] = (uint8_t)(*seq & 0xFF); (*seq)++;
        pkt[8] = (uint8_t)(ts >> 24); pkt[9] = (uint8_t)(ts >> 16);
        pkt[10] = (uint8_t)(ts >> 8); pkt[11] = (uint8_t)(ts);
        pkt[12] = 0x11; pkt[13] = 0x22; pkt[14] = 0x33; pkt[15] = 0x44;
        pkt[16] = (uint8_t)(nri | 28); /* FU-A indicator */
        pkt[17] = (uint8_t)(ntype | (first ? 0x80 : 0) | (last ? 0x40 : 0));
        memcpy(pkt + 18, p, chunk);
        if (omni_socket_send_all(sock, pkt, 4 + rtp_len) < 0) return false;
        p += chunk; rem -= chunk; first = false;
    }
    return true;
}

static void *rtsp_node_client_worker(void *arg) {
    NodeClientArg *ca = (NodeClientArg *)arg;
    CameraNodeServer *srv = ca->srv;
    omni_socket_t sock = ca->client;
    free(ca);

    omni_mutex_lock(&srv->lock);
    srv->active_rtsp_clients++;
    omni_mutex_unlock(&srv->lock);

    omni_socket_set_timeout(sock, 5000, 5000);
    CameraNodeConfig cfg;
    db_get_node_config(srv->db, &cfg);

    char buf[4096];
    bool playing = false;
    uint16_t rtp_seq = 1;
    uint32_t rtp_ts = 0;

    static const uint8_t SPS[] = { 0x67, 0x42, 0xC0, 0x1F, 0xDA, 0x01, 0x40, 0x16, 0xEC, 0x04, 0x40 };
    static const uint8_t PPS[] = { 0x68, 0xCE, 0x3C, 0x80 };
    char sps_b64[64], pps_b64[64];
    omni_base64_encode(SPS, sizeof(SPS), sps_b64, sizeof(sps_b64));
    omni_base64_encode(PPS, sizeof(PPS), pps_b64, sizeof(pps_b64));

    while (srv->running && !playing) {
        int n = (int)recv(sock, buf, sizeof(buf) - 1, 0);
        if (n <= 0) goto done;
        buf[n] = '\0';
        char method[32] = {0}, uri[256] = {0};
        sscanf(buf, "%31s %255s", method, uri);
        int cseq = 1;
        const char *cs = omni_strcasestr(buf, "CSeq:");
        if (cs) cseq = atoi(cs + 5);

        if (!check_rtsp_basic_auth(&cfg, buf) && strcmp(method, "OPTIONS") != 0) {
            char resp[256];
            snprintf(resp, sizeof(resp),
                     "RTSP/1.0 401 Unauthorized\r\nCSeq: %d\r\nWWW-Authenticate: Basic realm=\"OmniView Node\"\r\n\r\n", cseq);
            omni_socket_send_all(sock, resp, strlen(resp));
            continue;
        }
        char resp[2048];
        if (strcmp(method, "OPTIONS") == 0) {
            snprintf(resp, sizeof(resp),
                     "RTSP/1.0 200 OK\r\nCSeq: %d\r\nPublic: OPTIONS, DESCRIBE, SETUP, PLAY, GET_PARAMETER, TEARDOWN\r\nServer: OmniView-C-Node/1.0\r\n\r\n", cseq);
            omni_socket_send_all(sock, resp, strlen(resp));
        } else if (strcmp(method, "DESCRIBE") == 0) {
            char sdp[1024];
            snprintf(sdp, sizeof(sdp),
                     "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=%s\r\nt=0 0\r\n"
                     "m=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n"
                     "a=fmtp:96 packetization-mode=1;sprop-parameter-sets=%s,%s\r\n"
                     "a=framesize:96 %d-%d\r\na=control:track1\r\n",
                     cfg.node_name, sps_b64, pps_b64, cfg.width > 0 ? cfg.width : 1280, cfg.height > 0 ? cfg.height : 720);
            snprintf(resp, sizeof(resp),
                     "RTSP/1.0 200 OK\r\nCSeq: %d\r\nContent-Type: application/sdp\r\nContent-Length: %zu\r\n\r\n%s",
                     cseq, strlen(sdp), sdp);
            omni_socket_send_all(sock, resp, strlen(resp));
        } else if (strcmp(method, "SETUP") == 0) {
            snprintf(resp, sizeof(resp),
                     "RTSP/1.0 200 OK\r\nCSeq: %d\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\nSession: 12345678\r\n\r\n", cseq);
            omni_socket_send_all(sock, resp, strlen(resp));
        } else if (strcmp(method, "PLAY") == 0) {
            snprintf(resp, sizeof(resp),
                     "RTSP/1.0 200 OK\r\nCSeq: %d\r\nSession: 12345678\r\nRange: npt=0.000-\r\n\r\n", cseq);
            omni_socket_send_all(sock, resp, strlen(resp));
            playing = true;
        } else if (strcmp(method, "TEARDOWN") == 0) {
            snprintf(resp, sizeof(resp), "RTSP/1.0 200 OK\r\nCSeq: %d\r\n\r\n", cseq);
            omni_socket_send_all(sock, resp, strlen(resp));
            goto done;
        } else {
            snprintf(resp, sizeof(resp), "RTSP/1.0 200 OK\r\nCSeq: %d\r\n\r\n", cseq);
            omni_socket_send_all(sock, resp, strlen(resp));
        }
    }

#ifdef OMNI_HAVE_FFMPEG
    /* Real hardware camera capture (Windows DirectShow / Linux V4L2) when FFmpeg libavdevice is linked */
    if (playing && cfg.source_device[0]) {
        avdevice_register_all();
        const AVInputFormat *ifmt = av_find_input_format(
#ifdef _WIN32
            "dshow"
#else
            "v4l2"
#endif
        );
        AVFormatContext *fmt = NULL;
        if (ifmt && avformat_open_input(&fmt, cfg.source_device, ifmt, NULL) == 0 &&
            avformat_find_stream_info(fmt, NULL) >= 0) {
            AVPacket *pkt = av_packet_alloc();
            while (srv->running && pkt && av_read_frame(fmt, pkt) >= 0) {
                if (!send_rtp_nalu_tcp(sock, pkt->data, (size_t)pkt->size, &rtp_seq, rtp_ts)) {
                    av_packet_unref(pkt);
                    break;
                }
                rtp_ts += 4500;
                omni_mutex_lock(&srv->lock); srv->frames_sent++; omni_mutex_unlock(&srv->lock);
                av_packet_unref(pkt);
            }
            av_packet_free(&pkt);
            avformat_close_input(&fmt);
            goto done;
        }
    }
#endif

    /* Check for TEARDOWN / GET_PARAMETER non-blockingly while streaming */
    while (srv->running && playing) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(sock, &rfds);
        struct timeval tv = { 0, 0 };
        if (select((int)sock + 1, &rfds, NULL, NULL, &tv) > 0) {
            char creq[512] = {0};
            int cn = (int)recv(sock, creq, sizeof(creq) - 1, 0);
            if (cn <= 0) break;
            int cs = 1;
            const char *csp = omni_strcasestr(creq, "CSeq:");
            if (csp) cs = atoi(csp + 5);
            char cresp[128];
            snprintf(cresp, sizeof(cresp), "RTSP/1.0 200 OK\r\nCSeq: %d\r\n\r\n", cs);
            omni_socket_send_all(sock, cresp, strlen(cresp));
            if (omni_strncasecmp(creq, "TEARDOWN", 8) == 0) break;
        }
        if (!send_rtp_nalu_tcp(sock, SPS, sizeof(SPS), &rtp_seq, rtp_ts) ||
            !send_rtp_nalu_tcp(sock, PPS, sizeof(PPS), &rtp_seq, rtp_ts)) break;
        rtp_ts += 4500;
        omni_mutex_lock(&srv->lock);
        srv->frames_sent++;
        omni_mutex_unlock(&srv->lock);
        omni_sleep_ms(50);
    }

done:
    omni_socket_close(sock);
    omni_mutex_lock(&srv->lock);
    srv->active_rtsp_clients--;
    omni_mutex_unlock(&srv->lock);
    return NULL;
}

static void *rtsp_node_accept_worker(void *arg) {
    CameraNodeServer *srv = (CameraNodeServer *)arg;
    while (srv->running) {
        struct sockaddr_in cli;
        socklen_t clen = sizeof(cli);
        omni_socket_t s = accept(srv->rtsp_listen, (struct sockaddr *)&cli, &clen);
        if (s == OMNI_INVALID_SOCKET) { if (!srv->running) break; omni_sleep_ms(50); continue; }
        NodeClientArg *ca = (NodeClientArg *)malloc(sizeof(NodeClientArg));
        if (!ca) { omni_socket_close(s); continue; }
        ca->srv = srv; ca->client = s;
        omni_thread_t t;
        if (omni_thread_create(&t, rtsp_node_client_worker, ca)) omni_thread_detach(t);
        else { free(ca); omni_socket_close(s); }
    }
    return NULL;
}

static void *ctrl_node_accept_worker(void *arg) {
    CameraNodeServer *srv = (CameraNodeServer *)arg;
    while (srv->running) {
        struct sockaddr_in cli;
        socklen_t clen = sizeof(cli);
        omni_socket_t s = accept(srv->ctrl_listen, (struct sockaddr *)&cli, &clen);
        if (s == OMNI_INVALID_SOCKET) { if (!srv->running) break; omni_sleep_ms(50); continue; }
        omni_socket_set_timeout(s, 3000, 3000);
        char req[2048] = {0};
        int n = (int)recv(s, req, sizeof(req) - 1, 0);
        if (n > 0) {
            char method[16] = {0}, path[256] = {0};
            sscanf(req, "%15s %255s", method, path);
            const char *body = strstr(req, "\r\n\r\n");
            body = body ? (body + 4) : "";

            JsonBuf jb;
            jbuf_init(&jb, 1024);
            if (strcmp(method, "POST") == 0 && strncmp(path, "/command", 8) == 0) {
                char cmd[64] = {0}, val[128] = {0}, msg[256] = {0};
                json_get_string(body, "command", cmd, sizeof(cmd));
                json_get_string(body, "value", val, sizeof(val));
                bool ok = camera_node_command(srv, cmd, val, msg, sizeof(msg));
                jbuf_append_raw(&jb, "{");
                jbuf_kv_bool(&jb, "ok", ok, true);
                jbuf_kv_str(&jb, "message", msg, false);
                jbuf_append_raw(&jb, "}");
            } else {
                CameraNodeConfig cfg;
                db_get_node_config(srv->db, &cfg);
                HubSystemHealth h;
                omni_get_system_health(srv->db->recordings_dir, srv->started_at_ms, &h);
                NodeThermalDecision td = node_evaluate_thermal(
                    h.battery_temp_c, h.battery_percent, h.is_plugged_in,
                    cfg.width, cfg.height, cfg.fps, cfg.bitrate_kbps, cfg.thermal_guard_enabled);

                omni_mutex_lock(&srv->lock);
                int clients = srv->active_rtsp_clients;
                bool torch = srv->torch_enabled;
                bool siren = srv->siren_active;
                float zoom = srv->zoom_ratio;
                uint64_t frames = srv->frames_sent;
                omni_mutex_unlock(&srv->lock);

                jbuf_append_raw(&jb, "{");
                jbuf_kv_str(&jb, "nodeId", cfg.node_id, true);
                jbuf_kv_str(&jb, "nodeName", cfg.node_name, true);
                jbuf_kv_int(&jb, "rtspPort", cfg.rtsp_port, true);
                jbuf_kv_int(&jb, "controlPort", cfg.control_port, true);
                jbuf_kv_str(&jb, "streamPath", cfg.stream_path, true);
                jbuf_kv_bool(&jb, "isStreaming", srv->running, true);
                jbuf_kv_int(&jb, "activeClients", clients, true);
                jbuf_kv_str(&jb, "lensFacing", cfg.lens_facing, true);
                jbuf_kv_bool(&jb, "torchEnabled", torch, true);
                jbuf_kv_bool(&jb, "sirenActive", siren, true);
                jbuf_kv_double(&jb, "zoomRatio", zoom, true);
                jbuf_kv_int(&jb, "batteryPercent", h.battery_percent, true);
                jbuf_kv_bool(&jb, "isCharging", h.is_plugged_in, true);
                jbuf_kv_double(&jb, "batteryTempC", h.battery_temp_c, true);
                jbuf_kv_int(&jb, "thermalLevel", td.level, true);
                jbuf_kv_int(&jb, "targetFps", td.target_fps, true);
                jbuf_kv_int(&jb, "encodedFrames", (int64_t)frames, false);
                jbuf_append_raw(&jb, "}");
            }
            char hdr[256];
            snprintf(hdr, sizeof(hdr),
                     "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n", jb.len);
            omni_socket_send_all(s, hdr, strlen(hdr));
            omni_socket_send_all(s, jb.data, jb.len);
            jbuf_free(&jb);
        }
        omni_socket_close(s);
    }
    return NULL;
}

void camera_node_init(CameraNodeServer *srv, OmniDatabase *db) {
    memset(srv, 0, sizeof(*srv));
    srv->db = db;
    srv->rtsp_listen = OMNI_INVALID_SOCKET;
    srv->ctrl_listen = OMNI_INVALID_SOCKET;
    srv->zoom_ratio = 1.0f;
    omni_mutex_init(&srv->lock);
}

void camera_node_destroy(CameraNodeServer *srv) {
    camera_node_stop(srv);
    omni_mutex_destroy(&srv->lock);
}

bool camera_node_start(CameraNodeServer *srv) {
    if (srv->started) return true;
    CameraNodeConfig cfg;
    db_get_node_config(srv->db, &cfg);
    srv->rtsp_listen = omni_tcp_listen("0.0.0.0", cfg.rtsp_port > 0 ? cfg.rtsp_port : 8554, 16);
    srv->ctrl_listen = omni_tcp_listen("0.0.0.0", cfg.control_port > 0 ? cfg.control_port : 8555, 16);
    if (srv->rtsp_listen == OMNI_INVALID_SOCKET || srv->ctrl_listen == OMNI_INVALID_SOCKET) {
        omni_socket_close(srv->rtsp_listen); srv->rtsp_listen = OMNI_INVALID_SOCKET;
        omni_socket_close(srv->ctrl_listen); srv->ctrl_listen = OMNI_INVALID_SOCKET;
        return false;
    }
    srv->running = true;
    srv->started_at_ms = omni_now_ms();
    omni_thread_create(&srv->rtsp_thread, rtsp_node_accept_worker, srv);
    omni_thread_create(&srv->ctrl_thread, ctrl_node_accept_worker, srv);
    srv->started = true;
    return true;
}

void camera_node_stop(CameraNodeServer *srv) {
    if (!srv->started) return;
    srv->running = false;
    omni_socket_close(srv->rtsp_listen); srv->rtsp_listen = OMNI_INVALID_SOCKET;
    omni_socket_close(srv->ctrl_listen); srv->ctrl_listen = OMNI_INVALID_SOCKET;
    omni_thread_join(srv->rtsp_thread);
    omni_thread_join(srv->ctrl_thread);
    srv->started = false;
}

bool camera_node_command(CameraNodeServer *srv, const char *cmd, const char *value,
                         char *out_msg, size_t msg_cap) {
    if (!cmd || !cmd[0]) { omni_strlcpy(out_msg, "Empty command", msg_cap); return false; }
    omni_mutex_lock(&srv->lock);
    if (omni_strcasecmp(cmd, "torch") == 0) {
        srv->torch_enabled = (value && (omni_strcasecmp(value, "on") == 0 || strcmp(value, "1") == 0 || omni_strcasecmp(value, "true") == 0));
        snprintf(out_msg, msg_cap, "Torch %s", srv->torch_enabled ? "ON" : "OFF");
    } else if (omni_strcasecmp(cmd, "siren") == 0) {
        srv->siren_active = (value && (omni_strcasecmp(value, "on") == 0 || strcmp(value, "1") == 0 || omni_strcasecmp(value, "true") == 0));
#ifdef _WIN32
        if (srv->siren_active) Beep(1800, 400);
#else
        if (srv->siren_active) { fputc('\a', stdout); fflush(stdout); }
#endif
        snprintf(out_msg, msg_cap, "Siren %s", srv->siren_active ? "ON" : "OFF");
    } else if (omni_strcasecmp(cmd, "zoom") == 0) {
        float z = value ? (float)atof(value) : 1.0f;
        if (z < 1.0f) z = 1.0f;
        if (z > 8.0f) z = 8.0f;
        srv->zoom_ratio = z;
        snprintf(out_msg, msg_cap, "Zoom %.1fx", z);
    } else if (omni_strcasecmp(cmd, "lens") == 0) {
        CameraNodeConfig cfg;
        db_get_node_config(srv->db, &cfg);
        omni_strlcpy(cfg.lens_facing, (value && omni_strcasecmp(value, "FRONT") == 0) ? "FRONT" : "BACK", sizeof(cfg.lens_facing));
        db_set_node_config(srv->db, &cfg);
        snprintf(out_msg, msg_cap, "Lens %s", cfg.lens_facing);
    } else {
        omni_mutex_unlock(&srv->lock);
        snprintf(out_msg, msg_cap, "Unknown node command: %s", cmd);
        return false;
    }
    omni_mutex_unlock(&srv->lock);
    return true;
}
