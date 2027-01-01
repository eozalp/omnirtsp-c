#include "discovery.h"
#include "crypto.h"
#include "platform.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void discovery_build_ws_probe_xml(const char *uuid, char *out, size_t out_cap) {
    snprintf(out, out_cap,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
        "<e:Envelope xmlns:e=\"http://www.w3.org/2003/05/soap-envelope\""
        " xmlns:w=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\""
        " xmlns:d=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\""
        " xmlns:dn=\"http://www.onvif.org/ver10/network/wsdl\">"
        "<e:Header>"
        "<w:MessageID>uuid:%s</w:MessageID>"
        "<w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>"
        "<w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>"
        "</e:Header>"
        "<e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></e:Body>"
        "</e:Envelope>", uuid);
}

void discovery_detect_brand(const char *text, char *out_brand, size_t brand_cap,
                            char *out_rtsp_path, size_t path_cap) {
    omni_strlcpy(out_brand, "Generic ONVIF/RTSP", brand_cap);
    omni_strlcpy(out_rtsp_path, "/stream1", path_cap);
    if (!text || !text[0]) return;
    struct { const char *kw; const char *brand; const char *path; } hints[] = {
        { "hikvision", "Hikvision", "/Streaming/Channels/101" },
        { "dahua",     "Dahua",     "/cam/realmonitor?channel=1&subtype=0" },
        { "amcrest",   "Amcrest",   "/cam/realmonitor?channel=1&subtype=0" },
        { "tapo",      "TP-Link Tapo", "/stream1" },
        { "tp-link",   "TP-Link",   "/stream1" },
        { "reolink",   "Reolink",   "/h264Preview_01_main" },
        { "axis",      "Axis",      "/axis-media/media.amp" },
        { "uniview",   "Uniview",   "/media/video1" },
        { "ezviz",     "EZVIZ",     "/h264_stream" },
        { "imou",      "Imou",      "/cam/realmonitor?channel=1&subtype=0" },
        { "foscam",    "Foscam",    "/videoMain" },
        { "wyze",      "Wyze",      "/live" },
        { "omniview",  "OmniView Node", "/live" },
        { "omnicam",   "OmniView Node", "/live" }
    };
    for (size_t i = 0; i < sizeof(hints)/sizeof(hints[0]); i++) {
        if (omni_strcasestr(text, hints[i].kw)) {
            omni_strlcpy(out_brand, hints[i].brand, brand_cap);
            omni_strlcpy(out_rtsp_path, hints[i].path, path_cap);
            return;
        }
    }
}

static bool extract_xml_tag_text(const char *xml, const char *tag_suffix, char *out, size_t out_cap) {
    out[0] = '\0';
    const char *p = xml;
    size_t slen = strlen(tag_suffix);
    while ((p = strchr(p, '<')) != NULL) {
        p++;
        if (*p == '/' || *p == '?' || *p == '!') continue;
        const char *gt = strchr(p, '>');
        if (!gt) break;
        const char *name_end = p;
        while (name_end < gt && *name_end != ' ' && *name_end != '\t' && *name_end != '/') name_end++;
        const char *colon = NULL;
        for (const char *q = p; q < name_end; q++) if (*q == ':') colon = q;
        const char *local = colon ? (colon + 1) : p;
        size_t llen = (size_t)(name_end - local);
        if (llen == slen && omni_strncasecmp(local, tag_suffix, slen) == 0) {
            const char *val_start = gt + 1;
            const char *val_end = strchr(val_start, '<');
            if (!val_end) return false;
            size_t vlen = (size_t)(val_end - val_start);
            if (vlen >= out_cap) vlen = out_cap - 1;
            memcpy(out, val_start, vlen);
            out[vlen] = '\0';
            return true;
        }
        p = gt + 1;
    }
    return false;
}

bool discovery_parse_ws_response(const char *xml, const char *sender_ip, DiscoveredCamera *out) {
    if (!xml || !sender_ip || !out) return false;
    if (!omni_strcasestr(xml, "ProbeMatch") && !omni_strcasestr(xml, "XAddrs")) return false;
    memset(out, 0, sizeof(*out));
    omni_strlcpy(out->ip_address, sender_ip, sizeof(out->ip_address));
    snprintf(out->id, sizeof(out->id), "disc_%s", sender_ip);
    out->rtsp_port = 554;
    out->onvif_port = 80;
    out->has_onvif = true;

    char xaddrs[512] = {0}, scopes[512] = {0};
    extract_xml_tag_text(xml, "XAddrs", xaddrs, sizeof(xaddrs));
    extract_xml_tag_text(xml, "Scopes", scopes, sizeof(scopes));
    char *sp = strchr(xaddrs, ' ');
    if (sp) *sp = '\0';
    omni_strlcpy(out->xaddr, xaddrs, sizeof(out->xaddr));

    const char *hp = strstr(xaddrs, "://");
    if (hp) {
        hp += 3;
        const char *colon = strchr(hp, ':');
        const char *slash = strchr(hp, '/');
        if (colon && (!slash || colon < slash)) {
            int p = atoi(colon + 1);
            if (p > 0 && p <= 65535) out->onvif_port = p;
        }
    }

    char path[128];
    discovery_detect_brand(scopes[0] ? scopes : xml, out->brand_hint, sizeof(out->brand_hint), path, sizeof(path));
    snprintf(out->name, sizeof(out->name), "%s (%s)", out->brand_hint, sender_ip);
    snprintf(out->suggested_rtsp_url, sizeof(out->suggested_rtsp_url),
             "rtsp://%s:%d%s", sender_ip, out->rtsp_port, path);
    return true;
}

static bool probe_rtsp_options(const char *ip, int port, char *banner, size_t banner_cap) {
    banner[0] = '\0';
    omni_socket_t s = omni_tcp_connect(ip, port, 220);
    if (s == OMNI_INVALID_SOCKET) return false;
    char req[256];
    snprintf(req, sizeof(req), "OPTIONS rtsp://%s:%d/ RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: OmniView-C/1.0\r\n\r\n", ip, port);
    omni_socket_send_all(s, req, strlen(req));
    int n = (int)recv(s, banner, (int)(banner_cap - 1), 0);
    omni_socket_close(s);
    if (n > 0) banner[n] = '\0';
    return true;
}

typedef struct {
    unsigned int a, b, c;
    int next_host;
    omni_mutex_t lock;
    DiscoveredCamera *list;
    int *count;
    int max_count;
} SubnetScanCtx;

static void add_or_merge_locked(DiscoveredCamera *list, int *count, int max_count, const DiscoveredCamera *cand) {
    for (int i = 0; i < *count; i++) {
        if (strcmp(list[i].ip_address, cand->ip_address) == 0) {
            if (cand->has_onvif && !list[i].has_onvif) {
                list[i].has_onvif = true;
                list[i].onvif_port = cand->onvif_port;
                if (cand->xaddr[0]) omni_strlcpy(list[i].xaddr, cand->xaddr, sizeof(list[i].xaddr));
            }
            return;
        }
    }
    if (*count < max_count) list[(*count)++] = *cand;
}

/* Parallel worker scanning all 1..254 hosts in /24 subnet across RTSP/ONVIF ports */
static void *subnet_scan_worker(void *arg) {
    SubnetScanCtx *ctx = (SubnetScanCtx *)arg;
    static const int rtsp_ports[] = { 554, 8554, 10554 };

    while (1) {
        omni_mutex_lock(&ctx->lock);
        int h = ctx->next_host++;
        omni_mutex_unlock(&ctx->lock);
        if (h > 254) break;

        char ip[64];
        snprintf(ip, sizeof(ip), "%u.%u.%u.%d", ctx->a, ctx->b, ctx->c, h);
        for (size_t pi = 0; pi < sizeof(rtsp_ports)/sizeof(rtsp_ports[0]); pi++) {
            int port = rtsp_ports[pi];
            int64_t t0 = omni_monotonic_ms();
            char banner[512];
            if (probe_rtsp_options(ip, port, banner, sizeof(banner))) {
                DiscoveredCamera dc;
                memset(&dc, 0, sizeof(dc));
                snprintf(dc.id, sizeof(dc.id), "lan_%s_%d", ip, port);
                omni_strlcpy(dc.ip_address, ip, sizeof(dc.ip_address));
                dc.rtsp_port = port;
                dc.onvif_port = (port == 8554) ? 8555 : 80;
                dc.latency_ms = (int)(omni_monotonic_ms() - t0);
                char path[128];
                discovery_detect_brand(banner, dc.brand_hint, sizeof(dc.brand_hint), path, sizeof(path));
                snprintf(dc.name, sizeof(dc.name), "%s (%s)", dc.brand_hint, ip);
                snprintf(dc.suggested_rtsp_url, sizeof(dc.suggested_rtsp_url),
                         "rtsp://%s:%d%s", ip, port, path);
                omni_mutex_lock(&ctx->lock);
                add_or_merge_locked(ctx->list, ctx->count, ctx->max_count, &dc);
                omni_mutex_unlock(&ctx->lock);
                break;
            }
        }
    }
    return NULL;
}

int discovery_scan_network(OmniDatabase *db, DiscoveredCamera *out_list, int max_count) {
    int count = 0;

    /* Dual-wave ONVIF WS-Discovery (239.255.255.250:3702 + broadcast) */
    omni_socket_t udp = socket(AF_INET, SOCK_DGRAM, 0);
    if (udp != OMNI_INVALID_SOCKET) {
        int yes = 1;
        setsockopt(udp, SOL_SOCKET, SO_BROADCAST, (const char *)&yes, sizeof(yes));
        omni_socket_set_timeout(udp, 250, 250);
        char uuid[37], probe[1024];
        omni_uuid_v4(uuid);
        discovery_build_ws_probe_xml(uuid, probe, sizeof(probe));

        struct sockaddr_in mcast, bcast;
        memset(&mcast, 0, sizeof(mcast));
        mcast.sin_family = AF_INET; mcast.sin_port = htons(3702);
        inet_pton(AF_INET, "239.255.255.250", &mcast.sin_addr);
        memset(&bcast, 0, sizeof(bcast));
        bcast.sin_family = AF_INET; bcast.sin_port = htons(3702);
        bcast.sin_addr.s_addr = htonl(INADDR_BROADCAST);

        for (int w = 0; w < 2; w++) {
            sendto(udp, probe, (int)strlen(probe), 0, (struct sockaddr *)&mcast, sizeof(mcast));
            sendto(udp, probe, (int)strlen(probe), 0, (struct sockaddr *)&bcast, sizeof(bcast));
            int64_t deadline = omni_monotonic_ms() + 800;
            while (omni_monotonic_ms() < deadline) {
                char buf[4096];
                struct sockaddr_in from;
                socklen_t flen = sizeof(from);
                int n = (int)recvfrom(udp, buf, sizeof(buf) - 1, 0, (struct sockaddr *)&from, &flen);
                if (n <= 0) break;
                buf[n] = '\0';
                char ip[64];
                inet_ntop(AF_INET, &from.sin_addr, ip, sizeof(ip));
                DiscoveredCamera dc;
                if (discovery_parse_ws_response(buf, ip, &dc)) {
                    add_or_merge_locked(out_list, &count, max_count, &dc);
                }
            }
        }
        omni_socket_close(udp);
    }

    /* Full /24 concurrent scan (32 worker threads) on active LAN interfaces */
    NetworkEndpoint eps[OMNI_MAX_ENDPOINTS];
    int ep_n = omni_enumerate_endpoints(8088, NULL, eps, OMNI_MAX_ENDPOINTS);
    for (int e = 0; e < ep_n && count < max_count; e++) {
        if (eps[e].kind != ENDPOINT_WIFI_LAN && eps[e].kind != ENDPOINT_HOTSPOT_USB) continue;
        unsigned int a, b, c, d;
        if (sscanf(eps[e].ip_address, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) continue;

        SubnetScanCtx ctx;
        ctx.a = a; ctx.b = b; ctx.c = c;
        ctx.next_host = 1;
        ctx.list = out_list;
        ctx.count = &count;
        ctx.max_count = max_count;
        omni_mutex_init(&ctx.lock);

        const int NUM_WORKERS = 32;
        omni_thread_t workers[32];
        int started = 0;
        for (int i = 0; i < NUM_WORKERS; i++) {
            if (omni_thread_create(&workers[started], subnet_scan_worker, &ctx)) started++;
        }
        for (int i = 0; i < started; i++) omni_thread_join(workers[i]);
        omni_mutex_destroy(&ctx.lock);
    }

    if (db) {
        CameraEntity existing[OMNI_MAX_CAMERAS];
        int en = db_get_cameras(db, existing, OMNI_MAX_CAMERAS);
        for (int i = 0; i < count; i++) {
            for (int j = 0; j < en; j++) {
                if (strstr(existing[j].rtsp_url, out_list[i].ip_address)) {
                    out_list[i].already_added = true;
                    break;
                }
            }
        }
    }
    return count;
}
