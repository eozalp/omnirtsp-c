#include "onvif_ptz.h"
#include "crypto.h"
#include "platform.h"
#include "rtsp_client.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static void xml_escape(const char *in, char *out, size_t cap) {
    size_t o = 0;
    for (size_t i = 0; in && in[i] && o + 6 < cap; i++) {
        switch (in[i]) {
            case '&':  memcpy(out + o, "&amp;", 5);  o += 5; break;
            case '<':  memcpy(out + o, "&lt;", 4);   o += 4; break;
            case '>':  memcpy(out + o, "&gt;", 4);   o += 4; break;
            case '"':  memcpy(out + o, "&quot;", 6); o += 6; break;
            case '\'': memcpy(out + o, "&apos;", 6); o += 6; break;
            default:   out[o++] = in[i]; break;
        }
    }
    if (cap > 0) out[o] = '\0';
}

static void build_soap_envelope_with_offset(const char *username, const char *password,
                                            int64_t clock_offset_ms,
                                            const char *body_xml, char *out, size_t out_cap) {
    char sec_hdr[1024] = {0};
    if (username && username[0]) {
        uint8_t nonce_raw[16];
        omni_random_bytes(nonce_raw, sizeof(nonce_raw));
        char nonce_b64[64];
        omni_base64_encode(nonce_raw, sizeof(nonce_raw), nonce_b64, sizeof(nonce_b64));

        char created[48];
        omni_format_iso8601_utc(omni_now_ms() + clock_offset_ms, created, sizeof(created));

        const char *pwd = password ? password : "";
        size_t clen = strlen(created), plen = strlen(pwd);
        uint8_t *cat = (uint8_t *)malloc(16 + clen + plen);
        char digest_b64[64] = {0};
        if (cat) {
            memcpy(cat, nonce_raw, 16);
            memcpy(cat + 16, created, clen);
            memcpy(cat + 16 + clen, pwd, plen);
            uint8_t sha1_out[20];
            omni_sha1(cat, 16 + clen + plen, sha1_out);
            omni_base64_encode(sha1_out, 20, digest_b64, sizeof(digest_b64));
            free(cat);
        }

        char user_esc[256];
        xml_escape(username, user_esc, sizeof(user_esc));
        snprintf(sec_hdr, sizeof(sec_hdr),
            "<s:Header>"
            "<Security s:mustUnderstand=\"1\" xmlns=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd\">"
            "<UsernameToken>"
            "<Username>%s</Username>"
            "<Password Type=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest\">%s</Password>"
            "<Nonce EncodingType=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary\">%s</Nonce>"
            "<Created xmlns=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd\">%s</Created>"
            "</UsernameToken></Security></s:Header>",
            user_esc, digest_b64, nonce_b64, created);
    }

    snprintf(out, out_cap,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
        "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\""
        " xmlns:tds=\"http://www.onvif.org/ver10/device/wsdl\""
        " xmlns:tptz=\"http://www.onvif.org/ver20/ptz/wsdl\""
        " xmlns:trt=\"http://www.onvif.org/ver10/media/wsdl\""
        " xmlns:tt=\"http://www.onvif.org/ver10/schema\">"
        "%s<s:Body>%s</s:Body></s:Envelope>",
        sec_hdr, body_xml);
}

void onvif_build_soap_envelope(const char *username, const char *password,
                               const char *body_xml, char *out, size_t out_cap) {
    build_soap_envelope_with_offset(username, password, 0, body_xml, out, out_cap);
}

void onvif_build_continuous_move_body(const char *profile_token, float pan, float tilt, float zoom,
                                      char *out, size_t out_cap) {
    char tok[256];
    xml_escape((profile_token && profile_token[0]) ? profile_token : "profile_1", tok, sizeof(tok));
    snprintf(out, out_cap,
        "<tptz:ContinuousMove><tptz:ProfileToken>%s</tptz:ProfileToken>"
        "<tptz:Velocity><tt:PanTilt x=\"%.3f\" y=\"%.3f\"/><tt:Zoom x=\"%.3f\"/></tptz:Velocity>"
        "</tptz:ContinuousMove>", tok, pan, tilt, zoom);
}

void onvif_build_relative_move_body(const char *profile_token, float pan, float tilt, float zoom,
                                    char *out, size_t out_cap) {
    char tok[256];
    xml_escape((profile_token && profile_token[0]) ? profile_token : "profile_1", tok, sizeof(tok));
    snprintf(out, out_cap,
        "<tptz:RelativeMove><tptz:ProfileToken>%s</tptz:ProfileToken>"
        "<tptz:Translation><tt:PanTilt x=\"%.3f\" y=\"%.3f\"/><tt:Zoom x=\"%.3f\"/></tptz:Translation>"
        "</tptz:RelativeMove>", tok, pan, tilt, zoom);
}

void onvif_build_stop_body(const char *profile_token, char *out, size_t out_cap) {
    char tok[256];
    xml_escape((profile_token && profile_token[0]) ? profile_token : "profile_1", tok, sizeof(tok));
    snprintf(out, out_cap,
        "<tptz:Stop><tptz:ProfileToken>%s</tptz:ProfileToken><tptz:PanTilt>true</tptz:PanTilt><tptz:Zoom>true</tptz:Zoom></tptz:Stop>",
        tok);
}

static void build_http_digest(const char *www_auth, const char *method, const char *uri,
                              const char *user, const char *pass, char *out, size_t cap) {
    char realm[128] = {0}, nonce[128] = {0}, qop[32] = {0};
    const char *r = omni_strcasestr(www_auth, "realm=\"");
    if (r) { r += 7; const char *e = strchr(r, '\"'); if (e && (size_t)(e-r) < sizeof(realm)) memcpy(realm, r, (size_t)(e-r)); }
    const char *n = omni_strcasestr(www_auth, "nonce=\"");
    if (n) { n += 7; const char *e = strchr(n, '\"'); if (e && (size_t)(e-n) < sizeof(nonce)) memcpy(nonce, n, (size_t)(e-n)); }
    const char *q = omni_strcasestr(www_auth, "qop=\"");
    if (q) { q += 5; const char *e = strchr(q, '\"'); if (e && (size_t)(e-q) < sizeof(qop)) memcpy(qop, q, (size_t)(e-q)); }

    char a1[384], a2[384], ha1[33], ha2[33], resp_in[512], resp[33];
    snprintf(a1, sizeof(a1), "%s:%s:%s", user, realm, pass ? pass : "");
    omni_md5_hex((const uint8_t *)a1, strlen(a1), ha1);
    snprintf(a2, sizeof(a2), "%s:%s", method, uri);
    omni_md5_hex((const uint8_t *)a2, strlen(a2), ha2);

    if (strstr(qop, "auth")) {
        char cnonce[17];
        omni_random_hex(cnonce, 8);
        snprintf(resp_in, sizeof(resp_in), "%s:%s:00000001:%s:auth:%s", ha1, nonce, cnonce, ha2);
        omni_md5_hex((const uint8_t *)resp_in, strlen(resp_in), resp);
        snprintf(out, cap,
            "Authorization: Digest username=\"%s\", realm=\"%s\", nonce=\"%s\", uri=\"%s\", qop=auth, nc=00000001, cnonce=\"%s\", response=\"%s\"\r\n",
            user, realm, nonce, uri, cnonce, resp);
    } else {
        snprintf(resp_in, sizeof(resp_in), "%s:%s:%s", ha1, nonce, ha2);
        omni_md5_hex((const uint8_t *)resp_in, strlen(resp_in), resp);
        snprintf(out, cap,
            "Authorization: Digest username=\"%s\", realm=\"%s\", nonce=\"%s\", uri=\"%s\", response=\"%s\"\r\n",
            user, realm, nonce, uri, resp);
    }
}

static int soap_http_post_once(const char *host, int port, const char *path,
                               const char *soap_xml, const char *auth_hdr,
                               char *resp_buf, size_t resp_cap) {
    resp_buf[0] = '\0';
    omni_socket_t s = omni_tcp_connect(host, port, 3000);
    if (s == OMNI_INVALID_SOCKET) return -1;

    size_t body_len = strlen(soap_xml);
    char hdr[1536];
    int hlen = snprintf(hdr, sizeof(hdr),
        "POST %s HTTP/1.1\r\nHost: %s:%d\r\nContent-Type: application/soap+xml; charset=utf-8\r\n"
        "Content-Length: %zu\r\n%sConnection: close\r\n\r\n",
        path, host, port, body_len, auth_hdr ? auth_hdr : "");

    if (omni_socket_send_all(s, hdr, (size_t)hlen) < 0 ||
        omni_socket_send_all(s, soap_xml, body_len) < 0) {
        omni_socket_close(s);
        return -1;
    }

    size_t total = 0;
    while (total + 1 < resp_cap) {
        int n = (int)recv(s, resp_buf + total, (int)(resp_cap - 1 - total), 0);
        if (n <= 0) break;
        total += (size_t)n;
    }
    resp_buf[total] = '\0';
    omni_socket_close(s);

    int status = 0;
    if (strncmp(resp_buf, "HTTP/", 5) == 0) {
        const char *sp = strchr(resp_buf, ' ');
        if (sp) status = atoi(sp + 1);
    }
    return status;
}

/* SOAP HTTP POST with automatic HTTP Digest (401) & Basic auth retry */
static int soap_http_post(const char *host, int port, const char *path,
                          const char *soap_xml, const char *user, const char *pass,
                          char *resp_buf, size_t resp_cap) {
    int code = soap_http_post_once(host, port, path, soap_xml, NULL, resp_buf, resp_cap);
    if (code == 401 && user && user[0]) {
        const char *wa = omni_strcasestr(resp_buf, "WWW-Authenticate:");
        char auth_hdr[768] = {0};
        if (wa && omni_strcasestr(wa, "Digest")) {
            build_http_digest(wa, "POST", path, user, pass, auth_hdr, sizeof(auth_hdr));
        } else {
            char raw[260], b64[384];
            snprintf(raw, sizeof(raw), "%s:%s", user, pass ? pass : "");
            omni_base64_encode((const uint8_t *)raw, strlen(raw), b64, sizeof(b64));
            snprintf(auth_hdr, sizeof(auth_hdr), "Authorization: Basic %s\r\n", b64);
        }
        code = soap_http_post_once(host, port, path, soap_xml, auth_hdr, resp_buf, resp_cap);
    }
    return code;
}

static int xml_extract_int(const char *xml, const char *tag) {
    char pat[64];
    snprintf(pat, sizeof(pat), "%s>", tag);
    const char *p = omni_strcasestr(xml, pat);
    if (!p) return -1;
    return atoi(p + strlen(pat));
}

/* Query ONVIF GetSystemDateAndTime to compute camera UTC clock skew for WS-Security */
static int64_t query_camera_clock_offset_ms(const char *host, int port) {
    char env[1024], resp[4096];
    onvif_build_soap_envelope(NULL, NULL, "<tds:GetSystemDateAndTime/>", env, sizeof(env));
    int code = soap_http_post_once(host, port, "/onvif/device_service", env, NULL, resp, sizeof(resp));
    if (code < 200 || code >= 300) return 0;
    const char *utc = omni_strcasestr(resp, "UTCDateTime");
    if (!utc) return 0;
    int yr = xml_extract_int(utc, "Year");
    int mo = xml_extract_int(utc, "Month");
    int dy = xml_extract_int(utc, "Day");
    int hr = xml_extract_int(utc, "Hour");
    int mn = xml_extract_int(utc, "Minute");
    int sc = xml_extract_int(utc, "Second");
    if (yr < 2000 || mo < 1 || dy < 1) return 0;
    struct tm t;
    memset(&t, 0, sizeof(t));
    t.tm_year = yr - 1900; t.tm_mon = mo - 1; t.tm_mday = dy;
    t.tm_hour = hr; t.tm_min = mn; t.tm_sec = sc;
#ifdef _WIN32
    time_t cam_sec = _mkgmtime(&t);
#else
    time_t cam_sec = timegm(&t);
#endif
    return ((int64_t)cam_sec * 1000LL) - omni_now_ms();
}

/* Dynamically discover PTZ or Media service path via GetCapabilities */
static bool discover_service_path(const char *host, int port, const char *user, const char *pass,
                                  int64_t clock_offset_ms, const char *section_tag,
                                  char *out_path, size_t path_cap) {
    char env[2048], resp[8192];
    build_soap_envelope_with_offset(user, pass, clock_offset_ms,
        "<tds:GetCapabilities><tds:Category>All</tds:Category></tds:GetCapabilities>",
        env, sizeof(env));
    int code = soap_http_post(host, port, "/onvif/device_service", env, user, pass, resp, sizeof(resp));
    if (code < 200 || code >= 300) return false;
    const char *sec = omni_strcasestr(resp, section_tag);
    if (!sec) return false;
    const char *xa = omni_strcasestr(sec, "XAddr>");
    if (!xa) return false;
    xa += 6;
    const char *slash = strstr(xa, "://");
    if (slash) {
        slash = strchr(slash + 3, '/');
        if (slash) {
            const char *end = strchr(slash, '<');
            size_t len = end ? (size_t)(end - slash) : strlen(slash);
            if (len > 0 && len < path_cap) {
                memcpy(out_path, slash, len);
                out_path[len] = '\0';
                return true;
            }
        }
    }
    return false;
}

static bool extract_first_profile_token(const char *xml, char *out, size_t out_cap) {
    const char *p = omni_strcasestr(xml, "Profiles");
    if (!p) return false;
    const char *tok = omni_strcasestr(p, "token=\"");
    if (!tok) return false;
    tok += 7;
    const char *end = strchr(tok, '\"');
    if (!end) return false;
    size_t len = (size_t)(end - tok);
    if (len >= out_cap) len = out_cap - 1;
    memcpy(out, tok, len);
    out[len] = '\0';
    return len > 0;
}

bool onvif_perform_ptz(const CameraEntity *cam, const char *action,
                       float pan, float tilt, float zoom, const char *preset_token,
                       char *out_msg, size_t msg_cap) {
    if (!cam || !action) { omni_strlcpy(out_msg, "Invalid camera or PTZ action", msg_cap); return false; }
    RtspParsedUrl u;
    if (!rtsp_parse_url(cam->rtsp_url, &u)) { omni_strlcpy(out_msg, "Invalid RTSP URL", msg_cap); return false; }
    const char *user = cam->username[0] ? cam->username : u.user;
    const char *pass = cam->password[0] ? cam->password : u.pass;
    int port = cam->onvif_port > 0 ? cam->onvif_port : 80;
    int64_t skew = query_camera_clock_offset_ms(u.host, port);

    char profile[128];
    omni_strlcpy(profile, cam->ptz_profile_token[0] ? cam->ptz_profile_token : "profile_1", sizeof(profile));

    char body[1024];
    if (omni_strcasecmp(action, "stop") == 0) onvif_build_stop_body(profile, body, sizeof(body));
    else if (omni_strcasecmp(action, "home") == 0 || omni_strcasecmp(action, "goto_home") == 0)
        snprintf(body, sizeof(body), "<tptz:GotoHomePosition><tptz:ProfileToken>%s</tptz:ProfileToken></tptz:GotoHomePosition>", profile);
    else if (omni_strcasecmp(action, "preset") == 0 && preset_token && preset_token[0])
        snprintf(body, sizeof(body), "<tptz:GotoPreset><tptz:ProfileToken>%s</tptz:ProfileToken><tptz:PresetToken>%s</tptz:PresetToken></tptz:GotoPreset>", profile, preset_token);
    else if (omni_strcasecmp(action, "relative") == 0) onvif_build_relative_move_body(profile, pan, tilt, zoom, body, sizeof(body));
    else onvif_build_continuous_move_body(profile, pan, tilt, zoom, body, sizeof(body));

    char env[2560], resp[4096], dyn_path[256] = {0};
    build_soap_envelope_with_offset(user, pass, skew, body, env, sizeof(env));

    if (discover_service_path(u.host, port, user, pass, skew, "PTZ>", dyn_path, sizeof(dyn_path))) {
        int code = soap_http_post(u.host, port, dyn_path, env, user, pass, resp, sizeof(resp));
        if (code >= 200 && code < 300) {
            snprintf(out_msg, msg_cap, "PTZ %s OK (%s:%d%s)", action, u.host, port, dyn_path);
            return true;
        }
    }

    static const char *ptz_paths[] = { "/onvif/ptz_service", "/onvif/PTZ", "/onvif/device_service" };
    for (size_t i = 0; i < sizeof(ptz_paths)/sizeof(ptz_paths[0]); i++) {
        int code = soap_http_post(u.host, port, ptz_paths[i], env, user, pass, resp, sizeof(resp));
        if (code >= 200 && code < 300) {
            snprintf(out_msg, msg_cap, "PTZ %s OK (%s:%d%s)", action, u.host, port, ptz_paths[i]);
            return true;
        }
    }
    snprintf(out_msg, msg_cap, "ONVIF PTZ %s failed on %s:%d", action, u.host, port);
    return false;
}

bool onvif_get_stream_uri(const CameraEntity *cam, char *out_uri, size_t uri_cap,
                          char *out_profile, size_t prof_cap) {
    RtspParsedUrl u;
    if (!rtsp_parse_url(cam->rtsp_url, &u)) return false;
    const char *user = cam->username[0] ? cam->username : u.user;
    const char *pass = cam->password[0] ? cam->password : u.pass;
    int port = cam->onvif_port > 0 ? cam->onvif_port : 80;
    int64_t skew = query_camera_clock_offset_ms(u.host, port);

    char media_path[256] = "/onvif/media_service";
    discover_service_path(u.host, port, user, pass, skew, "Media>", media_path, sizeof(media_path));

    char env[2048], resp[8192];
    build_soap_envelope_with_offset(user, pass, skew, "<trt:GetProfiles/>", env, sizeof(env));
    int code = soap_http_post(u.host, port, media_path, env, user, pass, resp, sizeof(resp));
    if (code < 200 || code >= 300) return false;

    char prof[128] = "profile_1";
    extract_first_profile_token(resp, prof, sizeof(prof));
    if (out_profile) omni_strlcpy(out_profile, prof, prof_cap);

    char body[512];
    snprintf(body, sizeof(body),
        "<trt:GetStreamUri><trt:StreamSetup><tt:Stream>RTP-Unicast</tt:Stream>"
        "<tt:Transport><tt:Protocol>RTSP</tt:Protocol></tt:Transport></trt:StreamSetup>"
        "<trt:ProfileToken>%s</trt:ProfileToken></trt:GetStreamUri>", prof);
    build_soap_envelope_with_offset(user, pass, skew, body, env, sizeof(env));
    code = soap_http_post(u.host, port, media_path, env, user, pass, resp, sizeof(resp));
    if (code >= 200 && code < 300) {
        const char *uri = omni_strcasestr(resp, "rtsp://");
        if (uri) {
            const char *end = strchr(uri, '<');
            size_t len = end ? (size_t)(end - uri) : strlen(uri);
            if (len >= uri_cap) len = uri_cap - 1;
            memcpy(out_uri, uri, len); out_uri[len] = '\0';
            return true;
        }
    }
    return false;
}

int onvif_get_presets(const CameraEntity *cam, OnvifPreset *out_list, int max_count) {
    RtspParsedUrl u;
    if (!rtsp_parse_url(cam->rtsp_url, &u)) return 0;
    const char *user = cam->username[0] ? cam->username : u.user;
    const char *pass = cam->password[0] ? cam->password : u.pass;
    int port = cam->onvif_port > 0 ? cam->onvif_port : 80;
    int64_t skew = query_camera_clock_offset_ms(u.host, port);
    const char *prof = cam->ptz_profile_token[0] ? cam->ptz_profile_token : "profile_1";

    char ptz_path[256] = "/onvif/ptz_service";
    discover_service_path(u.host, port, user, pass, skew, "PTZ>", ptz_path, sizeof(ptz_path));

    char body[256], env[2048], resp[8192];
    snprintf(body, sizeof(body), "<tptz:GetPresets><tptz:ProfileToken>%s</tptz:ProfileToken></tptz:GetPresets>", prof);
    build_soap_envelope_with_offset(user, pass, skew, body, env, sizeof(env));
    int code = soap_http_post(u.host, port, ptz_path, env, user, pass, resp, sizeof(resp));
    if (code < 200 || code >= 300) return 0;

    int count = 0;
    const char *p = resp;
    while (count < max_count && (p = omni_strcasestr(p, "Preset ")) != NULL) {
        const char *tok = omni_strcasestr(p, "token=\"");
        if (!tok) break;
        tok += 7;
        const char *tend = strchr(tok, '\"');
        if (!tend) break;
        OnvifPreset *pr = &out_list[count];
        memset(pr, 0, sizeof(*pr));
        size_t tlen = (size_t)(tend - tok);
        if (tlen >= sizeof(pr->token)) tlen = sizeof(pr->token) - 1;
        memcpy(pr->token, tok, tlen);
        snprintf(pr->name, sizeof(pr->name), "Preset %s", pr->token);
        const char *nstart = omni_strcasestr(tend, "Name>");
        if (nstart && nstart - tend < 200) {
            nstart += 5;
            const char *nend = strchr(nstart, '<');
            if (nend && (size_t)(nend - nstart) < sizeof(pr->name)) {
                memcpy(pr->name, nstart, (size_t)(nend - nstart));
                pr->name[nend - nstart] = '\0';
            }
        }
        count++;
        p = tend + 1;
    }
    return count;
}
