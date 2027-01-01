#include "storage_sync.h"
#include "crypto.h"
#include "platform.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#ifdef _WIN32
  #include <winnetwk.h>
  #pragma comment(lib, "mpr.lib")
#endif

#ifdef OMNI_HAVE_LIBCURL
#include <curl/curl.h>
#endif

#ifdef OMNI_HAVE_LIBSSH2
#include <libssh2.h>
#include <libssh2_sftp.h>
#endif

static void sanitize_segment(const char *in, char *out, size_t cap) {
    size_t o = 0;
    for (size_t i = 0; in && in[i] && o + 1 < cap; i++) {
        char c = in[i];
        if (isalnum((unsigned char)c) || c == '-' || c == '_') out[o++] = c;
        else out[o++] = '_';
    }
    if (o == 0 && cap > 1) out[o++] = 'x';
    out[o] = '\0';
}

static void trim_trailing_slash(char *s) {
    size_t l = strlen(s);
    while (l > 0 && (s[l - 1] == '/' || s[l - 1] == '\\')) s[--l] = '\0';
}

void storage_build_remote_path(const CloudConfigEntity *cfg, const RecordedClipEntity *clip,
                               char *out, size_t out_cap) {
    const char *base = strrchr(clip->file_path, OMNI_PATH_SEP);
    if (!base) base = strrchr(clip->file_path, '/');
    base = base ? (base + 1) : clip->file_path;
    char cam_safe[64], date_ymd[16];
    sanitize_segment(clip->camera_name[0] ? clip->camera_name : clip->camera_id, cam_safe, sizeof(cam_safe));
    omni_format_date_ymd(clip->timestamp_ms, date_ymd, sizeof(date_ymd));

    switch (cfg->folder_layout) {
        case FOLDER_LAYOUT_FLAT:
            snprintf(out, out_cap, "%s", base);
            break;
        case FOLDER_LAYOUT_BY_CAMERA:
            snprintf(out, out_cap, "%s/%s", cam_safe, base);
            break;
        case FOLDER_LAYOUT_BY_CAMERA_AND_DATE:
        default:
            snprintf(out, out_cap, "%s/%s/%s", cam_safe, date_ymd, base);
            break;
    }
}

void storage_s3_sign_v4(const char *access_key, const char *secret_key,
                        const char *region, const char *method,
                        const char *canonical_uri, const char *host,
                        const char *amz_date, const char *date_stamp,
                        const char *payload_sha256,
                        char *out_auth, size_t auth_cap) {
    char canonical_req[1024];
    snprintf(canonical_req, sizeof(canonical_req),
             "%s\n%s\n\nhost:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\n\n"
             "host;x-amz-content-sha256;x-amz-date\n%s",
             method, canonical_uri, host, payload_sha256, amz_date, payload_sha256);

    char creq_hash[65];
    omni_sha256_hex((const uint8_t *)canonical_req, strlen(canonical_req), creq_hash);

    char scope[128];
    snprintf(scope, sizeof(scope), "%s/%s/s3/aws4_request", date_stamp, region);

    char string_to_sign[512];
    snprintf(string_to_sign, sizeof(string_to_sign),
             "AWS4-HMAC-SHA256\n%s\n%s\n%s", amz_date, scope, creq_hash);

    char k_secret[300];
    snprintf(k_secret, sizeof(k_secret), "AWS4%s", secret_key);

    uint8_t k_date[32], k_region[32], k_service[32], k_signing[32], sig[32];
    omni_hmac_sha256((const uint8_t *)k_secret, strlen(k_secret),
                     (const uint8_t *)date_stamp, strlen(date_stamp), k_date);
    omni_hmac_sha256(k_date, 32, (const uint8_t *)region, strlen(region), k_region);
    omni_hmac_sha256(k_region, 32, (const uint8_t *)"s3", 2, k_service);
    omni_hmac_sha256(k_service, 32, (const uint8_t *)"aws4_request", 12, k_signing);
    omni_hmac_sha256(k_signing, 32, (const uint8_t *)string_to_sign, strlen(string_to_sign), sig);

    char sig_hex[65];
    omni_hex_encode(sig, 32, sig_hex);

    snprintf(out_auth, auth_cap,
             "AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=%s",
             access_key, scope, sig_hex);
}

static bool parse_http_host_port(const char *url, char *host, size_t hcap, int *port, char *path, size_t pcap) {
    host[0] = '\0';
    omni_strlcpy(path, "/", pcap);
    *port = 80;
    const char *p = strstr(url, "://");
    if (p) {
        if (omni_strncasecmp(url, "https", 5) == 0) *port = 443;
        p += 3;
    } else {
        p = url;
    }
    const char *slash = strchr(p, '/');
    const char *end = slash ? slash : (p + strlen(p));
    if (slash) omni_strlcpy(path, slash, pcap);
    const char *colon = NULL;
    for (const char *q = p; q < end; q++) if (*q == ':') colon = q;
    if (colon) {
        size_t hl = (size_t)(colon - p);
        if (hl >= hcap) hl = hcap - 1;
        memcpy(host, p, hl); host[hl] = '\0';
        *port = atoi(colon + 1);
    } else {
        size_t hl = (size_t)(end - p);
        if (hl >= hcap) hl = hcap - 1;
        memcpy(host, p, hl); host[hl] = '\0';
    }
    return host[0] != '\0';
}

/* RFC 959 multiline FTP reply reader (loops while line[3] == '-') */
static int ftp_read_reply(omni_socket_t ctrl, char *last_line, size_t cap) {
    last_line[0] = '\0';
    char code[4] = {0};
    bool multiline = false;
    for (int guard = 0; guard < 64; guard++) {
        if (omni_socket_recv_line(ctrl, last_line, cap) < 0) return -1;
        if (!multiline) {
            if (strlen(last_line) >= 4 && isdigit((unsigned char)last_line[0]) &&
                isdigit((unsigned char)last_line[1]) && isdigit((unsigned char)last_line[2])) {
                if (last_line[3] == '-') {
                    memcpy(code, last_line, 3);
                    multiline = true;
                    continue;
                }
                return atoi(last_line);
            }
            return atoi(last_line);
        } else {
            if (strlen(last_line) >= 4 && strncmp(last_line, code, 3) == 0 && last_line[3] == ' ') {
                return atoi(last_line);
            }
        }
    }
    return atoi(last_line);
}

/* Native Pure-C FTP passive upload with recursive MKD for parent directories */
static void ftp_mkdir_p(omni_socket_t ctrl, const char *remote_file_path) {
    char tmp[512];
    omni_strlcpy(tmp, remote_file_path, sizeof(tmp));
    char *last_slash = strrchr(tmp, '/');
    if (!last_slash || last_slash == tmp) return;
    *last_slash = '\0';

    char cur[512] = {0};
    char line[512], cmd[600];
    const char *p = tmp;
    if (*p == '/') { cur[0] = '/'; cur[1] = '\0'; p++; }
    while (*p) {
        const char *slash = strchr(p, '/');
        size_t seg_len = slash ? (size_t)(slash - p) : strlen(p);
        if (seg_len > 0) {
            size_t cl = strlen(cur);
            if (cl > 0 && cur[cl - 1] != '/' && cl + 1 < sizeof(cur)) { cur[cl++] = '/'; cur[cl] = '\0'; }
            if (cl + seg_len < sizeof(cur)) {
                memcpy(cur + cl, p, seg_len);
                cur[cl + seg_len] = '\0';
                snprintf(cmd, sizeof(cmd), "MKD %s\r\n", cur);
                omni_socket_send_all(ctrl, cmd, strlen(cmd));
                ftp_read_reply(ctrl, line, sizeof(line));
            }
        }
        if (!slash) break;
        p = slash + 1;
    }
}

static bool ftp_upload_file(const char *host, int port, const char *user, const char *pass,
                            const char *remote_path, const char *local_file,
                            char *err, size_t err_cap) {
    omni_socket_t ctrl = omni_tcp_connect(host, port > 0 ? port : 21, 5000);
    if (ctrl == OMNI_INVALID_SOCKET) { omni_strlcpy(err, "FTP connect failed", err_cap); return false; }
    char line[512], cmd[640];
    ftp_read_reply(ctrl, line, sizeof(line));
    snprintf(cmd, sizeof(cmd), "USER %s\r\n", user && user[0] ? user : "anonymous");
    omni_socket_send_all(ctrl, cmd, strlen(cmd));
    ftp_read_reply(ctrl, line, sizeof(line));
    snprintf(cmd, sizeof(cmd), "PASS %s\r\n", pass ? pass : "");
    omni_socket_send_all(ctrl, cmd, strlen(cmd));
    int auth_code = ftp_read_reply(ctrl, line, sizeof(line));
    if (auth_code != 230) { omni_strlcpy(err, "FTP auth failed", err_cap); omni_socket_close(ctrl); return false; }

    omni_socket_send_all(ctrl, "TYPE I\r\n", 8);
    ftp_read_reply(ctrl, line, sizeof(line));

    /* Ensure parent directories exist before STOR */
    ftp_mkdir_p(ctrl, remote_path);

    omni_socket_send_all(ctrl, "PASV\r\n", 6);
    ftp_read_reply(ctrl, line, sizeof(line));
    const char *lp = strchr(line, '(');
    unsigned int h1, h2, h3, h4, p1, p2;
    if (!lp || sscanf(lp + 1, "%u,%u,%u,%u,%u,%u", &h1, &h2, &h3, &h4, &p1, &p2) != 6) {
        omni_strlcpy(err, "FTP PASV failed", err_cap); omni_socket_close(ctrl); return false;
    }
    /* Connect to control host with PASV port (NAT/Docker safe) */
    int data_port = (int)(p1 * 256 + p2);
    omni_socket_t data = omni_tcp_connect(host, data_port, 5000);
    if (data == OMNI_INVALID_SOCKET) {
        char pasv_ip[64];
        snprintf(pasv_ip, sizeof(pasv_ip), "%u.%u.%u.%u", h1, h2, h3, h4);
        data = omni_tcp_connect(pasv_ip, data_port, 5000);
    }
    if (data == OMNI_INVALID_SOCKET) { omni_strlcpy(err, "FTP data channel failed", err_cap); omni_socket_close(ctrl); return false; }

    snprintf(cmd, sizeof(cmd), "STOR %s\r\n", remote_path);
    omni_socket_send_all(ctrl, cmd, strlen(cmd));
    int stor_code = ftp_read_reply(ctrl, line, sizeof(line));
    if (stor_code < 100 || stor_code >= 200) {
        snprintf(err, err_cap, "FTP STOR rejected: %s", line);
        omni_socket_close(data); omni_socket_close(ctrl);
        return false;
    }
    FILE *f = fopen(local_file, "rb");
    bool ok = false;
    if (f) {
        uint8_t buf[16384]; size_t n; ok = true;
        while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
            if (omni_socket_send_all(data, buf, n) < 0) { ok = false; break; }
        }
        fclose(f);
    }
    omni_socket_close(data);
    int fin_code = ftp_read_reply(ctrl, line, sizeof(line));
    omni_socket_send_all(ctrl, "QUIT\r\n", 6);
    omni_socket_close(ctrl);
    return ok && (fin_code == 226 || fin_code == 250);
}

#ifdef OMNI_HAVE_LIBSSH2
static void sftp_mkdir_p(LIBSSH2_SFTP *sftp, const char *remote_file_path) {
    char tmp[512];
    omni_strlcpy(tmp, remote_file_path, sizeof(tmp));
    char *last = strrchr(tmp, '/');
    if (!last || last == tmp) return;
    *last = '\0';
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            libssh2_sftp_mkdir(sftp, tmp, 0755);
            *p = '/';
        }
    }
    libssh2_sftp_mkdir(sftp, tmp, 0755);
}

static bool sftp_upload_file(const char *host, int port, const char *user, const char *pass,
                             const char *remote_path, const char *local_file,
                             char *err, size_t err_cap) {
    omni_socket_t sock = omni_tcp_connect(host, port > 0 ? port : 22, 5000);
    if (sock == OMNI_INVALID_SOCKET) { omni_strlcpy(err, "SFTP TCP connect failed", err_cap); return false; }
    LIBSSH2_SESSION *sess = libssh2_session_init();
    if (!sess || libssh2_session_handshake(sess, (libssh2_socket_t)sock) != 0) {
        omni_strlcpy(err, "SSH handshake failed", err_cap);
        if (sess) libssh2_session_free(sess);
        omni_socket_close(sock);
        return false;
    }
    if (libssh2_userauth_password(sess, user, pass ? pass : "") != 0) {
        omni_strlcpy(err, "SFTP authentication failed", err_cap);
        libssh2_session_disconnect(sess, "bye");
        libssh2_session_free(sess);
        omni_socket_close(sock);
        return false;
    }
    LIBSSH2_SFTP *sftp = libssh2_sftp_init(sess);
    if (!sftp) {
        omni_strlcpy(err, "SFTP init failed", err_cap);
        libssh2_session_disconnect(sess, "bye");
        libssh2_session_free(sess);
        omni_socket_close(sock);
        return false;
    }
    sftp_mkdir_p(sftp, remote_path);
    LIBSSH2_SFTP_HANDLE *fh = libssh2_sftp_open(sftp, remote_path,
        LIBSSH2_FXF_WRITE | LIBSSH2_FXF_CREAT | LIBSSH2_FXF_TRUNC,
        LIBSSH2_SFTP_S_IRUSR | LIBSSH2_SFTP_S_IWUSR | LIBSSH2_SFTP_S_IRGRP | LIBSSH2_SFTP_S_IROTH);
    bool ok = false;
    if (fh) {
        FILE *f = fopen(local_file, "rb");
        if (f) {
            char buf[16384]; size_t n; ok = true;
            while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
                char *p = buf; size_t rem = n;
                while (rem > 0) {
                    ssize_t w = libssh2_sftp_write(fh, p, rem);
                    if (w < 0) { ok = false; break; }
                    p += w; rem -= (size_t)w;
                }
                if (!ok) break;
            }
            fclose(f);
        }
        libssh2_sftp_close(fh);
    } else {
        omni_strlcpy(err, "SFTP remote file open failed", err_cap);
    }
    libssh2_sftp_shutdown(sftp);
    libssh2_session_disconnect(sess, "bye");
    libssh2_session_free(sess);
    omni_socket_close(sock);
    return ok;
}
#endif

#ifdef OMNI_HAVE_LIBCURL
static size_t curl_discard_cb(void *ptr, size_t size, size_t nmemb, void *ud) {
    (void)ptr; (void)ud;
    return size * nmemb;
}

/* Explicit READFUNCTION for Windows CRT/DLL safety */
static size_t curl_read_file_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
    return fread(ptr, size, nmemb, (FILE *)userdata);
}

static void webdav_mkcol_p(const char *base_url, const char *rel_path,
                           const char *user, const char *pass) {
    char tmp[256];
    omni_strlcpy(tmp, rel_path, sizeof(tmp));
    char *last = strrchr(tmp, '/');
    if (!last) return;
    *last = '\0';

    char acc[256] = {0};
    const char *p = tmp;
    while (*p) {
        const char *slash = strchr(p, '/');
        size_t sl = slash ? (size_t)(slash - p) : strlen(p);
        if (sl > 0) {
            if (acc[0]) strncat(acc, "/", sizeof(acc) - strlen(acc) - 1);
            strncat(acc, p, sl < sizeof(acc) - strlen(acc) - 1 ? sl : sizeof(acc) - strlen(acc) - 1);
            char url[1024];
            snprintf(url, sizeof(url), "%s/%s", base_url, acc);
            CURL *c = curl_easy_init();
            if (c) {
                curl_easy_setopt(c, CURLOPT_URL, url);
                curl_easy_setopt(c, CURLOPT_CUSTOMREQUEST, "MKCOL");
                curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, curl_discard_cb);
                curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT, 5L);
                curl_easy_setopt(c, CURLOPT_TIMEOUT, 10L);
                if (user && user[0]) {
                    curl_easy_setopt(c, CURLOPT_USERNAME, user);
                    curl_easy_setopt(c, CURLOPT_PASSWORD, pass ? pass : "");
                }
                curl_easy_perform(c);
                curl_easy_cleanup(c);
            }
        }
        if (!slash) break;
        p = slash + 1;
    }
}

static bool libcurl_upload_file(const char *url, const char *local_file,
                                const char *user, const char *pass,
                                const char *const *headers, int header_count,
                                bool is_post, char *err, size_t err_cap) {
    FILE *f = fopen(local_file, "rb");
    if (!f) { omni_strlcpy(err, "Cannot open local clip", err_cap); return false; }
    int64_t fsize = omni_file_size(local_file);

    CURL *curl = curl_easy_init();
    if (!curl) { fclose(f); omni_strlcpy(err, "curl_easy_init failed", err_cap); return false; }

    struct curl_slist *hdrs = NULL;
    for (int i = 0; i < header_count; i++) {
        if (headers[i] && headers[i][0]) hdrs = curl_slist_append(hdrs, headers[i]);
    }
    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_READFUNCTION, curl_read_file_cb);
    curl_easy_setopt(curl, CURLOPT_READDATA, f);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_discard_cb);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 10L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 120L);
    if (is_post) {
        curl_easy_setopt(curl, CURLOPT_POST, 1L);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)fsize);
    } else {
        curl_easy_setopt(curl, CURLOPT_UPLOAD, 1L);
        curl_easy_setopt(curl, CURLOPT_INFILESIZE_LARGE, (curl_off_t)fsize);
    }
    if (user && user[0]) {
        curl_easy_setopt(curl, CURLOPT_USERNAME, user);
        curl_easy_setopt(curl, CURLOPT_PASSWORD, pass ? pass : "");
    }
    if (hdrs) curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);

    CURLcode res = curl_easy_perform(curl);
    long http_code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
    bool ok = (res == CURLE_OK) && (http_code == 0 || (http_code >= 200 && http_code < 300));
    if (!ok) {
        snprintf(err, err_cap, "libcurl error: %s (HTTP %ld)", curl_easy_strerror(res), http_code);
    }
    if (hdrs) curl_slist_free_all(hdrs);
    curl_easy_cleanup(curl);
    fclose(f);
    return ok;
}

/* Google Drive multipart upload with real filename metadata */
static bool libcurl_gdrive_upload(const char *token, const char *filename, const char *local_file,
                                  char *err, size_t err_cap) {
    size_t flen = 0;
    char *fdata = omni_file_read_all(local_file, &flen);
    if (!fdata) { omni_strlcpy(err, "Cannot read local clip", err_cap); return false; }

    const char *boundary = "omniview_gdrive_boundary_7f3a";
    char prefix[512];
    int plen = snprintf(prefix, sizeof(prefix),
        "--%s\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n"
        "{\"name\":\"%s\",\"mimeType\":\"video/mp4\"}\r\n"
        "--%s\r\nContent-Type: video/mp4\r\n\r\n",
        boundary, filename, boundary);
    char suffix[64];
    int slen = snprintf(suffix, sizeof(suffix), "\r\n--%s--\r\n", boundary);

    size_t total = (size_t)plen + flen + (size_t)slen;
    uint8_t *body = (uint8_t *)malloc(total);
    if (!body) { free(fdata); omni_strlcpy(err, "OOM", err_cap); return false; }
    memcpy(body, prefix, (size_t)plen);
    memcpy(body + plen, fdata, flen);
    memcpy(body + plen + flen, suffix, (size_t)slen);
    free(fdata);

    CURL *curl = curl_easy_init();
    bool ok = false;
    if (curl) {
        char h_auth[600], h_ct[128];
        snprintf(h_auth, sizeof(h_auth), "Authorization: Bearer %s", token);
        snprintf(h_ct, sizeof(h_ct), "Content-Type: multipart/related; boundary=%s", boundary);
        struct curl_slist *hdrs = NULL;
        hdrs = curl_slist_append(hdrs, h_auth);
        hdrs = curl_slist_append(hdrs, h_ct);
        curl_easy_setopt(curl, CURLOPT_URL, "https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart");
        curl_easy_setopt(curl, CURLOPT_POST, 1L);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)total);
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_discard_cb);
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, 120L);
        CURLcode res = curl_easy_perform(curl);
        long http_code = 0;
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
        ok = (res == CURLE_OK) && (http_code >= 200 && http_code < 300);
        if (!ok) snprintf(err, err_cap, "Google Drive error: %s (HTTP %ld)", curl_easy_strerror(res), http_code);
        curl_slist_free_all(hdrs);
        curl_easy_cleanup(curl);
    }
    free(body);
    return ok;
}
#endif

/* Native Windows SMB2/SMB3 UNC upload via WNetAddConnection2A */
static bool smb_upload_file(const CloudConfigEntity *cfg, const char *rel_path,
                            const char *local_file, char *out_url, size_t url_cap,
                            char *err, size_t err_cap) {
#ifdef _WIN32
    char unc_share[512];
    snprintf(unc_share, sizeof(unc_share), "\\\\%s\\%s", cfg->smb_host, cfg->smb_share);
    NETRESOURCEA nr;
    memset(&nr, 0, sizeof(nr));
    nr.dwType = RESOURCETYPE_DISK;
    nr.lpRemoteName = unc_share;
    WNetAddConnection2A(&nr,
        cfg->smb_password[0] ? cfg->smb_password : NULL,
        cfg->smb_username[0] ? cfg->smb_username : NULL,
        0);

    char rel_win[256];
    omni_strlcpy(rel_win, rel_path, sizeof(rel_win));
    for (char *p = rel_win; *p; p++) if (*p == '/') *p = '\\';

    char dst_path[1024];
    if (cfg->smb_subfolder[0]) {
        snprintf(dst_path, sizeof(dst_path), "%s\\%s\\%s", unc_share, cfg->smb_subfolder, rel_win);
    } else {
        snprintf(dst_path, sizeof(dst_path), "%s\\%s", unc_share, rel_win);
    }
    char dir_only[1024];
    omni_strlcpy(dir_only, dst_path, sizeof(dir_only));
    char *last_sep = strrchr(dir_only, '\\');
    if (last_sep) { *last_sep = '\0'; omni_mkdir_p(dir_only); }

    bool ok = omni_file_copy(local_file, dst_path);
    if (ok) omni_strlcpy(out_url, dst_path, url_cap);
    else snprintf(err, err_cap, "Windows SMB copy failed (%lu)", (unsigned long)GetLastError());
    return ok;
#else
    (void)cfg; (void)rel_path; (void)local_file; (void)out_url; (void)url_cap;
    omni_strlcpy(err, "Native SMB2/SMB3 UNC upload is built-in on Windows; on Linux/Termux mount SMB or use FTP/SFTP/WebDAV", err_cap);
    return false;
#endif
}

StorageConnectionTestResult storage_test_connection(const CloudConfigEntity *cfg) {
    StorageConnectionTestResult res;
    memset(&res, 0, sizeof(res));
    int64_t t0 = omni_monotonic_ms();
    char host[256] = {0}, path[256] = "/";
    int port = 80;
    switch (cfg->provider) {
        case CLOUD_PROVIDER_SMB_CIFS:
            omni_strlcpy(res.protocol_label, "SMB/CIFS", sizeof(res.protocol_label));
            omni_strlcpy(host, cfg->smb_host, sizeof(host));
            port = cfg->smb_port > 0 ? cfg->smb_port : 445;
            break;
        case CLOUD_PROVIDER_FTP_NAS:
            omni_strlcpy(res.protocol_label,
                cfg->nas_sub_protocol == NAS_SUB_SFTP ? "SFTP" :
                (cfg->nas_sub_protocol == NAS_SUB_HTTP_GATEWAY ? "HTTP Gateway" : "FTP"),
                sizeof(res.protocol_label));
            omni_strlcpy(host, cfg->nas_host, sizeof(host));
            port = cfg->nas_port > 0 ? cfg->nas_port : (cfg->nas_sub_protocol == NAS_SUB_SFTP ? 22 : 21);
            break;
        case CLOUD_PROVIDER_AWS_S3:
            omni_strlcpy(res.protocol_label, "AWS S3 / MinIO", sizeof(res.protocol_label));
            parse_http_host_port(cfg->s3_endpoint, host, sizeof(host), &port, path, sizeof(path));
            break;
        case CLOUD_PROVIDER_WEBDAV:
            omni_strlcpy(res.protocol_label, "WebDAV", sizeof(res.protocol_label));
            parse_http_host_port(cfg->endpoint_url, host, sizeof(host), &port, path, sizeof(path));
            break;
        case CLOUD_PROVIDER_WEBHOOK_REST:
            omni_strlcpy(res.protocol_label, "Webhook REST", sizeof(res.protocol_label));
            parse_http_host_port(cfg->endpoint_url, host, sizeof(host), &port, path, sizeof(path));
            break;
        case CLOUD_PROVIDER_GOOGLE_DRIVE:
            omni_strlcpy(res.protocol_label, "Google Drive", sizeof(res.protocol_label));
            omni_strlcpy(host, "www.googleapis.com", sizeof(host));
            port = 443;
            break;
    }
    if (!host[0]) { omni_strlcpy(res.summary, "Host/endpoint not configured", sizeof(res.summary)); return res; }
    omni_socket_t s = omni_tcp_connect(host, port, 3000);
    res.latency_ms = (int)(omni_monotonic_ms() - t0);
    if (s != OMNI_INVALID_SOCKET) {
        /* For FTP, verify actual multiline login banner + credentials */
        if (cfg->provider == CLOUD_PROVIDER_FTP_NAS && cfg->nas_sub_protocol == NAS_SUB_FTP) {
            char line[256], cmd[300];
            ftp_read_reply(s, line, sizeof(line));
            snprintf(cmd, sizeof(cmd), "USER %s\r\n", cfg->nas_username[0] ? cfg->nas_username : "anonymous");
            omni_socket_send_all(s, cmd, strlen(cmd));
            ftp_read_reply(s, line, sizeof(line));
            snprintf(cmd, sizeof(cmd), "PASS %s\r\n", cfg->nas_password);
            omni_socket_send_all(s, cmd, strlen(cmd));
            int code = ftp_read_reply(s, line, sizeof(line));
            omni_socket_send_all(s, "QUIT\r\n", 6);
            omni_socket_close(s);
            res.success = (code == 230);
            if (res.success) snprintf(res.summary, sizeof(res.summary), "FTP Auth OK (%dms)", res.latency_ms);
            else snprintf(res.summary, sizeof(res.summary), "FTP Auth Failed: %s", line);
            return res;
        }
        omni_socket_close(s);
        res.success = true;
        snprintf(res.summary, sizeof(res.summary), "Connected to %s:%d (%dms)", host, port, res.latency_ms);
        snprintf(res.details, sizeof(res.details), "%s endpoint reachable", res.protocol_label);
    } else {
        snprintf(res.summary, sizeof(res.summary), "Unreachable: %s:%d", host, port);
        omni_strlcpy(res.details, "TCP handshake timed out or refused", sizeof(res.details));
    }
    return res;
}

bool storage_upload_clip(OmniDatabase *db, const CloudConfigEntity *cfg,
                         RecordedClipEntity *clip, char *out_err, size_t err_cap) {
    if (!cfg || !clip || !omni_file_exists(clip->file_path)) {
        omni_strlcpy(out_err, "Clip file missing", err_cap);
        return false;
    }
    clip->cloud_sync_status = CLOUD_SYNC_UPLOADING;
    if (db) db_upsert_clip(db, clip);

    char rel_path[256];
    storage_build_remote_path(cfg, clip, rel_path, sizeof(rel_path));
    bool ok = false;

    if (cfg->provider == CLOUD_PROVIDER_FTP_NAS && cfg->nas_sub_protocol == NAS_SUB_FTP) {
        char base[256];
        omni_strlcpy(base, cfg->nas_remote_path[0] ? cfg->nas_remote_path : "", sizeof(base));
        trim_trailing_slash(base);
        char full_remote[512];
        snprintf(full_remote, sizeof(full_remote), "%s/%s", base, rel_path);
        ok = ftp_upload_file(cfg->nas_host, cfg->nas_port, cfg->nas_username, cfg->nas_password,
                             full_remote, clip->file_path, out_err, err_cap);
        if (ok) {
            snprintf(clip->cloud_storage_url, sizeof(clip->cloud_storage_url),
                     "ftp://%s:%d%s", cfg->nas_host, cfg->nas_port > 0 ? cfg->nas_port : 21, full_remote);
            omni_strlcpy(clip->cloud_provider, "FTP", sizeof(clip->cloud_provider));
        }
    }
    else if (cfg->provider == CLOUD_PROVIDER_SMB_CIFS && cfg->smb_host[0]) {
        ok = smb_upload_file(cfg, rel_path, clip->file_path,
                             clip->cloud_storage_url, sizeof(clip->cloud_storage_url),
                             out_err, err_cap);
        if (ok) omni_strlcpy(clip->cloud_provider, "SMB/CIFS", sizeof(clip->cloud_provider));
    }
#ifdef OMNI_HAVE_LIBSSH2
    else if (cfg->provider == CLOUD_PROVIDER_FTP_NAS && cfg->nas_sub_protocol == NAS_SUB_SFTP) {
        char base[256];
        omni_strlcpy(base, cfg->nas_remote_path[0] ? cfg->nas_remote_path : "/tmp", sizeof(base));
        trim_trailing_slash(base);
        char full_remote[512];
        snprintf(full_remote, sizeof(full_remote), "%s/%s", base, rel_path);
        ok = sftp_upload_file(cfg->nas_host, cfg->nas_port > 0 ? cfg->nas_port : 22,
                              cfg->nas_username, cfg->nas_password, full_remote,
                              clip->file_path, out_err, err_cap);
        if (ok) {
            snprintf(clip->cloud_storage_url, sizeof(clip->cloud_storage_url),
                     "sftp://%s:%d%s", cfg->nas_host, cfg->nas_port > 0 ? cfg->nas_port : 22, full_remote);
            omni_strlcpy(clip->cloud_provider, "SFTP", sizeof(clip->cloud_provider));
        }
    }
#endif
#ifdef OMNI_HAVE_LIBCURL
    else if (cfg->provider == CLOUD_PROVIDER_FTP_NAS && cfg->nas_sub_protocol == NAS_SUB_HTTP_GATEWAY && cfg->nas_host[0]) {
        char base[256];
        omni_strlcpy(base, cfg->nas_remote_path[0] ? cfg->nas_remote_path : "", sizeof(base));
        trim_trailing_slash(base);
        char url[1024];
        snprintf(url, sizeof(url), "http://%s:%d%s/%s",
                 cfg->nas_host, cfg->nas_port > 0 ? cfg->nas_port : 80, base, rel_path);
        ok = libcurl_upload_file(url, clip->file_path, cfg->nas_username, cfg->nas_password,
                                 NULL, 0, false, out_err, err_cap);
        if (ok) { omni_strlcpy(clip->cloud_storage_url, url, sizeof(clip->cloud_storage_url)); omni_strlcpy(clip->cloud_provider, "HTTP Gateway", sizeof(clip->cloud_provider)); }
    }
    else if (cfg->provider == CLOUD_PROVIDER_WEBDAV && cfg->endpoint_url[0]) {
        char ep[512]; omni_strlcpy(ep, cfg->endpoint_url, sizeof(ep)); trim_trailing_slash(ep);
        webdav_mkcol_p(ep, rel_path, cfg->webdav_username, cfg->webdav_password);
        char url[1024];
        snprintf(url, sizeof(url), "%s/%s", ep, rel_path);
        ok = libcurl_upload_file(url, clip->file_path, cfg->webdav_username, cfg->webdav_password,
                                 NULL, 0, false, out_err, err_cap);
        if (ok) { omni_strlcpy(clip->cloud_storage_url, url, sizeof(clip->cloud_storage_url)); omni_strlcpy(clip->cloud_provider, "WebDAV", sizeof(clip->cloud_provider)); }
    }
    else if (cfg->provider == CLOUD_PROVIDER_WEBHOOK_REST && cfg->endpoint_url[0]) {
        char h1[680] = {0};
        const char *hdrs[2];
        int hc = 0;
        if (cfg->custom_header_name[0] && cfg->custom_header_value[0]) {
            snprintf(h1, sizeof(h1), "%s: %s", cfg->custom_header_name, cfg->custom_header_value);
            hdrs[hc++] = h1;
        }
        hdrs[hc++] = "Content-Type: video/mp4";
        ok = libcurl_upload_file(cfg->endpoint_url, clip->file_path, NULL, NULL,
                                 hdrs, hc, true, out_err, err_cap);
        if (ok) { omni_strlcpy(clip->cloud_storage_url, cfg->endpoint_url, sizeof(clip->cloud_storage_url)); omni_strlcpy(clip->cloud_provider, "Webhook", sizeof(clip->cloud_provider)); }
    }
    else if (cfg->provider == CLOUD_PROVIDER_AWS_S3 && cfg->s3_endpoint[0]) {
        char ep[512]; omni_strlcpy(ep, cfg->s3_endpoint, sizeof(ep)); trim_trailing_slash(ep);
        char host[256], path[256], uri[512], url[1024];
        int port = 443;
        parse_http_host_port(ep, host, sizeof(host), &port, path, sizeof(path));
        char host_hdr[300];
        if (port != 80 && port != 443) snprintf(host_hdr, sizeof(host_hdr), "%s:%d", host, port);
        else omni_strlcpy(host_hdr, host, sizeof(host_hdr));
        snprintf(uri, sizeof(uri), "/%s/%s", cfg->s3_bucket, rel_path);
        snprintf(url, sizeof(url), "%s%s", ep, uri);
        size_t flen = 0;
        char *fdata = omni_file_read_all(clip->file_path, &flen);
        char sha_hex[65] = {0};
        if (fdata) { omni_sha256_hex((const uint8_t *)fdata, flen, sha_hex); free(fdata); }
        char iso[48], amz_date[32], date_stamp[16], auth[512];
        omni_format_iso8601_utc(omni_now_ms(), iso, sizeof(iso));
        snprintf(amz_date, sizeof(amz_date), "%.4s%.2s%.2sT%.2s%.2s%.2sZ", iso, iso+5, iso+8, iso+11, iso+14, iso+17);
        snprintf(date_stamp, sizeof(date_stamp), "%.4s%.2s%.2s", iso, iso+5, iso+8);
        storage_s3_sign_v4(cfg->s3_access_key, cfg->s3_secret_key, cfg->s3_region,
                           "PUT", uri, host_hdr, amz_date, date_stamp, sha_hex, auth, sizeof(auth));
        char h_date[64], h_sha[100], h_auth[560];
        snprintf(h_date, sizeof(h_date), "x-amz-date: %s", amz_date);
        snprintf(h_sha, sizeof(h_sha), "x-amz-content-sha256: %s", sha_hex);
        snprintf(h_auth, sizeof(h_auth), "Authorization: %s", auth);
        const char *hdrs[3] = { h_date, h_sha, h_auth };
        ok = libcurl_upload_file(url, clip->file_path, NULL, NULL, hdrs, 3, false, out_err, err_cap);
        if (ok) { omni_strlcpy(clip->cloud_storage_url, url, sizeof(clip->cloud_storage_url)); omni_strlcpy(clip->cloud_provider, "AWS S3", sizeof(clip->cloud_provider)); }
    }
    else if (cfg->provider == CLOUD_PROVIDER_GOOGLE_DRIVE && cfg->api_key_or_token[0]) {
        const char *fname = strrchr(clip->file_path, OMNI_PATH_SEP);
        fname = fname ? (fname + 1) : clip->file_path;
        ok = libcurl_gdrive_upload(cfg->api_key_or_token, fname, clip->file_path, out_err, err_cap);
        if (ok) { omni_strlcpy(clip->cloud_storage_url, "gdrive://uploaded", sizeof(clip->cloud_storage_url)); omni_strlcpy(clip->cloud_provider, "Google Drive", sizeof(clip->cloud_provider)); }
    }
#endif
    else {
        omni_strlcpy(out_err, "Provider credentials not configured", err_cap);
    }

    clip->cloud_sync_status = ok ? CLOUD_SYNC_SYNCED : CLOUD_SYNC_FAILED;
    if (db) db_upsert_clip(db, clip);
    if (ok && cfg->delete_local_after_upload) omni_file_delete(clip->file_path);
    return ok;
}

/* ==================== ASYNC UPLOAD QUEUE ==================== */
static void *upload_queue_worker(void *arg) {
    StorageUploadQueue *q = (StorageUploadQueue *)arg;
    for (;;) {
        char cid[64] = {0};
        omni_mutex_lock(&q->lock);
        while (q->running && q->count == 0) {
            omni_cond_wait(&q->cond, &q->lock);
        }
        if (!q->running && q->count == 0) {
            omni_mutex_unlock(&q->lock);
            break;
        }
        if (q->count > 0) {
            omni_strlcpy(cid, q->clip_ids[q->head], sizeof(cid));
            q->head = (q->head + 1) % STORAGE_QUEUE_MAX;
            q->count--;
        }
        omni_mutex_unlock(&q->lock);

        if (cid[0]) {
            RecordedClipEntity clip;
            CloudConfigEntity cfg;
            db_get_cloud_config(q->db, &cfg);
            if (db_get_clip(q->db, cid, &clip)) {
                int attempts = (cfg.upload_retries >= 0 ? cfg.upload_retries : 2) + 1;
                for (int a = 0; a < attempts && q->running; a++) {
                    char err[256] = {0};
                    if (storage_upload_clip(q->db, &cfg, &clip, err, sizeof(err))) break;
                    for (int w = 0; w < (a + 1) * 15 && q->running; w++) omni_sleep_ms(100);
                }
            }
        }
    }
    return NULL;
}

void storage_queue_init(StorageUploadQueue *q, OmniDatabase *db) {
    memset(q, 0, sizeof(*q));
    q->db = db;
    omni_mutex_init(&q->lock);
    omni_cond_init(&q->cond);
    q->running = true;
    q->started = false; /* Lazily spawned on first queued clip -> 0 idle threads when cloud backup unused */
}

void storage_queue_destroy(StorageUploadQueue *q) {
    omni_mutex_lock(&q->lock);
    q->running = false;
    omni_cond_broadcast(&q->cond);
    bool was_started = q->started;
    q->started = false;
    omni_mutex_unlock(&q->lock);
    if (was_started) { omni_thread_join(q->worker); }
    omni_cond_destroy(&q->cond);
    omni_mutex_destroy(&q->lock);
}

bool storage_queue_enqueue(StorageUploadQueue *q, const char *clip_id) {
    if (!q || !clip_id || !clip_id[0]) return false;
    omni_mutex_lock(&q->lock);
    if (!q->running || q->count >= STORAGE_QUEUE_MAX) { omni_mutex_unlock(&q->lock); return false; }
    omni_strlcpy(q->clip_ids[q->tail], clip_id, sizeof(q->clip_ids[q->tail]));
    q->tail = (q->tail + 1) % STORAGE_QUEUE_MAX;
    q->count++;
    if (!q->started) {
        if (omni_thread_create(&q->worker, upload_queue_worker, q)) q->started = true;
    }
    omni_cond_signal(&q->cond);
    omni_mutex_unlock(&q->lock);
    return true;
}

/* ==================== FULL /24 STORAGE DISCOVERY ==================== */
typedef struct {
    unsigned int a, b, c;
    char if_name[64];
    int next_host;
    omni_mutex_t lock;
    DiscoveredStorageEndpoint *list;
    int *count;
    int max_count;
} StorageScanCtx;

static void *storage_scan_worker(void *arg) {
    StorageScanCtx *ctx = (StorageScanCtx *)arg;
    static const struct { int port; CloudProviderType p; NasSubProtocol sub; const char *lbl; } probes[] = {
        { 445,  CLOUD_PROVIDER_SMB_CIFS, NAS_SUB_FTP,          "SMB/CIFS NAS" },
        { 21,   CLOUD_PROVIDER_FTP_NAS,  NAS_SUB_FTP,          "FTP Storage" },
        { 22,   CLOUD_PROVIDER_FTP_NAS,  NAS_SUB_SFTP,         "SFTP/SSH NAS" },
        { 9000, CLOUD_PROVIDER_AWS_S3,   NAS_SUB_HTTP_GATEWAY, "MinIO / S3" }
    };
    while (1) {
        omni_mutex_lock(&ctx->lock);
        int h = ctx->next_host++;
        omni_mutex_unlock(&ctx->lock);
        if (h > 254) break;
        char ip[64];
        snprintf(ip, sizeof(ip), "%u.%u.%u.%d", ctx->a, ctx->b, ctx->c, h);
        for (size_t pi = 0; pi < sizeof(probes)/sizeof(probes[0]); pi++) {
            int64_t t0 = omni_monotonic_ms();
            omni_socket_t s = omni_tcp_connect(ip, probes[pi].port, 180);
            if (s != OMNI_INVALID_SOCKET) {
                omni_socket_close(s);
                omni_mutex_lock(&ctx->lock);
                if (*ctx->count < ctx->max_count) {
                    DiscoveredStorageEndpoint *de = &ctx->list[(*ctx->count)++];
                    memset(de, 0, sizeof(*de));
                    omni_strlcpy(de->host, ip, sizeof(de->host));
                    de->port = probes[pi].port;
                    de->service_type = probes[pi].p;
                    de->sub_protocol = probes[pi].sub;
                    omni_strlcpy(de->label, probes[pi].lbl, sizeof(de->label));
                    omni_strlcpy(de->interface_hint, ctx->if_name, sizeof(de->interface_hint));
                    de->latency_ms = (int)(omni_monotonic_ms() - t0);
                }
                omni_mutex_unlock(&ctx->lock);
            }
        }
    }
    return NULL;
}

int storage_discover_lan_endpoints(DiscoveredStorageEndpoint *out_list, int max_count) {
    int count = 0;
    NetworkEndpoint eps[OMNI_MAX_ENDPOINTS];
    int ep_n = omni_enumerate_endpoints(8088, NULL, eps, OMNI_MAX_ENDPOINTS);
    for (int e = 0; e < ep_n && count < max_count; e++) {
        if (eps[e].kind != ENDPOINT_WIFI_LAN) continue;
        unsigned int a, b, c, d;
        if (sscanf(eps[e].ip_address, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) continue;
        StorageScanCtx ctx;
        ctx.a = a; ctx.b = b; ctx.c = c;
        omni_strlcpy(ctx.if_name, eps[e].interface_name, sizeof(ctx.if_name));
        ctx.next_host = 1;
        ctx.list = out_list; ctx.count = &count; ctx.max_count = max_count;
        omni_mutex_init(&ctx.lock);
        omni_thread_t workers[32];
        int started = 0;
        for (int i = 0; i < 32; i++) {
            if (omni_thread_create(&workers[started], storage_scan_worker, &ctx)) started++;
        }
        for (int i = 0; i < started; i++) omni_thread_join(workers[i]);
        omni_mutex_destroy(&ctx.lock);
    }
    return count;
}
