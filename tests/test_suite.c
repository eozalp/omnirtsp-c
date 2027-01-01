#include "omnirtsp.h"
#include "platform.h"
#include "crypto.h"
#include "json_util.h"
#include "db.h"
#include "mp4_muxer.h"
#include "rtsp_client.h"
#include "motion.h"
#include "discovery.h"
#include "onvif_ptz.h"
#include "recorder.h"
#include "timeline.h"
#include "storage_sync.h"
#include "camera_node.h"
#include "hub_server.h"
#include "qr_svg.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define ASSERT_TRUE(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "[FAIL] %s (line %d)\n", msg, __LINE__); } \
} while (0)

static void test_crypto(void) {
    /* SHA-256("abc") */
    char hex[65];
    omni_sha256_hex((const uint8_t *)"abc", 3, hex);
    ASSERT_TRUE(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0,
                "SHA-256 standard vector");

    /* MD5("abc") */
    char md5h[33];
    omni_md5_hex((const uint8_t *)"abc", 3, md5h);
    ASSERT_TRUE(strcmp(md5h, "900150983cd24fb0d6963f7d28e17f72") == 0,
                "MD5 standard vector");

    /* SHA-1("abc") */
    uint8_t s1[20];
    char s1h[41];
    omni_sha1((const uint8_t *)"abc", 3, s1);
    omni_hex_encode(s1, 20, s1h);
    ASSERT_TRUE(strcmp(s1h, "a9993e364706816aba3e25717850c26c9cd0d89d") == 0,
                "SHA-1 standard vector");

    /* PBKDF2-HMAC-SHA256 RFC 6070 vector: password="password", salt="salt", c=1 */
    uint8_t dk[32];
    char dkh[65];
    omni_pbkdf2_hmac_sha256((const uint8_t *)"password", 8, (const uint8_t *)"salt", 4, 1, dk, 32);
    omni_hex_encode(dk, 32, dkh);
    ASSERT_TRUE(strcmp(dkh, "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b") == 0,
                "PBKDF2-HMAC-SHA256 vector");

    /* Base64 roundtrip */
    char b64[64];
    uint8_t dec[64];
    omni_base64_encode((const uint8_t *)"OmniView:1234", 13, b64, sizeof(b64));
    size_t n = omni_base64_decode(b64, dec, sizeof(dec));
    ASSERT_TRUE(n == 13 && memcmp(dec, "OmniView:1234", 13) == 0, "Base64 roundtrip");
}

static void test_rtsp_url_and_motion(void) {
    RtspParsedUrl u;
    ASSERT_TRUE(rtsp_parse_url("rtsp://admin:pass123@192.168.1.50:8554/Streaming/Channels/101", &u),
                "Parse RTSP URL");
    ASSERT_TRUE(strcmp(u.user, "admin") == 0 && strcmp(u.pass, "pass123") == 0 &&
                strcmp(u.host, "192.168.1.50") == 0 && u.port == 8554 &&
                strcmp(u.path, "/Streaming/Channels/101") == 0,
                "RTSP URL fields");

    uint8_t black[MOTION_GRID_PIXELS * 3];
    uint8_t white[MOTION_GRID_PIXELS * 3];
    memset(black, 0, sizeof(black));
    memset(white, 255, sizeof(white));
    uint8_t luma1[MOTION_GRID_PIXELS], luma2[MOTION_GRID_PIXELS];
    int s0 = motion_compute_score_rgb24(black, NULL, luma1);
    int s1 = motion_compute_score_rgb24(white, luma1, luma2);
    ASSERT_TRUE(s0 == 0 && s1 == 100, "Motion luminance delta 0 -> 100%");
    ASSERT_TRUE(motion_sensitivity_to_threshold(100) == 3, "Motion sensitivity 100 -> 3%");
    ASSERT_TRUE(motion_sensitivity_to_threshold(50) == 18, "Motion sensitivity 50 -> 18%");
}

static void test_mp4_muxer(void) {
    const char *tmp = "./test_omni_out.mp4";
    OmniMp4Muxer m;
    ASSERT_TRUE(mp4_muxer_open(&m, tmp, 1280, 720), "fMP4 muxer open");
    static const uint8_t sps[] = { 0x67, 0x42, 0xC0, 0x1F, 0xDA, 0x01, 0x40, 0x16, 0xEC, 0x04, 0x40 };
    static const uint8_t pps[] = { 0x68, 0xCE, 0x3C, 0x80 };
    static const uint8_t idr[] = { 0x65, 0x88, 0x84, 0x00, 0x33, 0xFF };
    ASSERT_TRUE(mp4_muxer_write_nalu(&m, sps, sizeof(sps), 1000), "fMP4 write SPS");
    ASSERT_TRUE(mp4_muxer_write_nalu(&m, pps, sizeof(pps), 1000), "fMP4 write PPS");
    ASSERT_TRUE(mp4_muxer_write_nalu(&m, idr, sizeof(idr), 1000), "fMP4 write IDR 1");
    ASSERT_TRUE(mp4_muxer_flush_fragment(&m), "fMP4 mid-stream crash-proof fragment flush");
    ASSERT_TRUE(mp4_muxer_write_nalu(&m, idr, sizeof(idr), 2000), "fMP4 write IDR 2");
    int dur = mp4_muxer_close(&m);
    ASSERT_TRUE(dur >= 1 && omni_file_size(tmp) > 256, "fMP4 finalized & playable size");
    omni_file_delete(tmp);

    size_t init_len = 0, seg_len = 0;
    uint8_t *init = fmp4_build_init_segment(1280, 720, sps, sizeof(sps), pps, sizeof(pps), &init_len);
    uint8_t *seg = fmp4_build_media_segment(1, 0, idr, sizeof(idr), 3600, true, &seg_len);
    ASSERT_TRUE(init != NULL && init_len > 200 && seg != NULL && seg_len > 64, "MSE fMP4 init + media segment");
    free(init);
    free(seg);

    /* SQLite3 / DB persistence roundtrip */
    OmniDatabase *db = (OmniDatabase *)calloc(1, sizeof(OmniDatabase));
    ASSERT_TRUE(db != NULL && db_init(db, "./test_omni_db_dir"), "DB init");
    CameraEntity cam;
    memset(&cam, 0, sizeof(cam));
    omni_strlcpy(cam.id, "sql-cam-1", sizeof(cam.id));
    omni_strlcpy(cam.name, "Front Gate", sizeof(cam.name));
    omni_strlcpy(cam.rtsp_url, "rtsp://127.0.0.1:8554/live", sizeof(cam.rtsp_url));
    cam.is_enabled = true;
    ASSERT_TRUE(db_upsert_camera(db, &cam), "DB upsert camera");
    CameraEntity loaded;
    ASSERT_TRUE(db_get_camera(db, "sql-cam-1", &loaded) && strcmp(loaded.name, "Front Gate") == 0,
                "DB read camera back");
    db_destroy(db);
    free(db);
    omni_file_delete("./test_omni_db_dir/omniview.db");
    omni_file_delete("./test_omni_db_dir/omniview.db-wal");
    omni_file_delete("./test_omni_db_dir/omniview.db-shm");
}

static void test_discovery_onvif_and_s3(void) {
    const char *ws_xml =
        "<s:Envelope><s:Body><d:ProbeMatches><d:ProbeMatch>"
        "<d:Scopes>onvif://www.onvif.org/name/Hikvision</d:Scopes>"
        "<d:XAddrs>http://192.168.1.90:8000/onvif/device_service</d:XAddrs>"
        "</d:ProbeMatch></d:ProbeMatches></s:Body></s:Envelope>";
    DiscoveredCamera dc;
    ASSERT_TRUE(discovery_parse_ws_response(ws_xml, "192.168.1.90", &dc), "Parse WS-Discovery XML");
    ASSERT_TRUE(dc.onvif_port == 8000 && strcmp(dc.brand_hint, "Hikvision") == 0,
                "WS-Discovery port & brand hint");

    char env[2048], body[256];
    onvif_build_continuous_move_body("prof1", 0.5f, -0.2f, 0.0f, body, sizeof(body));
    onvif_build_soap_envelope("admin", "secret", body, env, sizeof(env));
    ASSERT_TRUE(strstr(env, "PasswordDigest") != NULL && strstr(env, "ContinuousMove") != NULL,
                "ONVIF SOAP WS-Security envelope");

    char auth[512];
    storage_s3_sign_v4("AKIAEXAMPLE", "SECRETEXAMPLE", "us-east-1", "PUT",
                       "/bucket/clip.mp4", "s3.amazonaws.com",
                       "20260101T000000Z", "20260101",
                       "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                       auth, sizeof(auth));
    ASSERT_TRUE(strncmp(auth, "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20260101/us-east-1/s3/aws4_request", 74) == 0,
                "AWS S3 SigV4 header format");
}

static void test_timeline_schedule_thermal_and_hub(void) {
    RecordedClipEntity clips[2];
    memset(clips, 0, sizeof(clips));
    omni_strlcpy(clips[0].id, "c1", sizeof(clips[0].id));
    omni_strlcpy(clips[0].camera_id, "cam1", sizeof(clips[0].camera_id));
    clips[0].timestamp_ms = 1700000000000LL;
    clips[0].duration_seconds = 60;
    omni_strlcpy(clips[1].id, "c2", sizeof(clips[1].id));
    omni_strlcpy(clips[1].camera_id, "cam1", sizeof(clips[1].camera_id));
    clips[1].timestamp_ms = 1700000120000LL; /* 60s gap after c1 ends */
    clips[1].duration_seconds = 30;

    StorageTimeline tl;
    timeline_build(clips, 2, "cam1", 0, &tl);
    ASSERT_TRUE(tl.count == 2 && tl.segments[1].gap_before_ms == 60000LL, "Timeline gap detection");
    TimelineSeekTarget st;
    ASSERT_TRUE(timeline_resolve_seek_wallclock(&tl, 1700000130000LL, &st) &&
                st.segment_index == 1 && st.position_in_clip_ms == 10000LL,
                "Timeline wallclock seek");
    timeline_free(&tl);

    RecordingScheduleEntity sched;
    memset(&sched, 0, sizeof(sched));
    sched.is_enabled = true;
    omni_strlcpy(sched.days_of_week, "MON,WED,FRI", sizeof(sched.days_of_week));
    sched.start_hour = 22; sched.start_minute = 0;
    sched.end_hour = 6; sched.end_minute = 0;
    ASSERT_TRUE(schedule_matches_time(&sched, 1, 23, 30), "Overnight schedule match (Mon 23:30)");
    ASSERT_TRUE(schedule_matches_time(&sched, 1, 5, 15), "Overnight schedule match (Mon 05:15)");
    ASSERT_TRUE(!schedule_matches_time(&sched, 2, 23, 30), "Schedule day filter (Tue)");

    NodeThermalDecision td = node_evaluate_thermal(49.0f, 15, false, 1920, 1080, 20, 2800, true);
    ASSERT_TRUE(td.level == THERMAL_CRITICAL_PROTECT && td.target_fps == 6 && td.low_battery_warning,
                "NodeThermalGuard critical throttle + low battery");

    HttpByteRange r;
    ASSERT_TRUE(hub_parse_byte_range("bytes=100-199", 1000, &r) && r.start == 100 && r.end == 199,
                "HTTP Range parsing");
    ASSERT_TRUE(hub_ip_allowed_for_scope("100.64.10.2", HUB_SCOPE_VPN_ONLY), "Tailscale IP allowed in VPN_ONLY");
    ASSERT_TRUE(!hub_ip_allowed_for_scope("192.168.1.5", HUB_SCOPE_VPN_ONLY), "LAN IP blocked in VPN_ONLY");
    ASSERT_TRUE(hub_ip_allowed_for_scope("192.168.1.5", HUB_SCOPE_LAN_AND_VPN), "LAN IP allowed in LAN_AND_VPN");

    /* Regression tests for Bug Hunt fixes */
    /* 1. JSON \uXXXX UTF-8 decoding (Turkish 'ş' = \u015f) */
    char ustr[64] = {0};
    ASSERT_TRUE(json_get_string("{\"name\":\"Giri\\u015f\"}", "name", ustr, sizeof(ustr)) &&
                strcmp(ustr, "Giri\xc5\x9f") == 0, "JSON \\uXXXX Turkish UTF-8 decode");

    /* 2. ONVIF XML escaping */
    char xenv[2048], xbody[256];
    onvif_build_stop_body("prof<&>1", xbody, sizeof(xbody));
    onvif_build_soap_envelope("user&<1>", "pw", xbody, xenv, sizeof(xenv));
    ASSERT_TRUE(strstr(xenv, "user&amp;&lt;1&gt;") != NULL && strstr(xenv, "prof&lt;&amp;&gt;1") != NULL,
                "ONVIF XML escaping");

    /* 3. rtsp_manager_get_sps_pps zeroes out lengths when camera missing (prevents stack info leak) */
    RtspStreamManager *rmgr = (RtspStreamManager *)calloc(1, sizeof(RtspStreamManager));
    rtsp_manager_init(rmgr);
    uint8_t sps_b[32], pps_b[32];
    size_t sl = sizeof(sps_b), pl = sizeof(pps_b);
    ASSERT_TRUE(!rtsp_manager_get_sps_pps(rmgr, "nonexistent", sps_b, &sl, pps_b, &pl) && sl == 0 && pl == 0,
                "rtsp_manager_get_sps_pps zeroes lengths on miss");
    rtsp_manager_destroy(rmgr);
    free(rmgr);

    /* 4. Permanent state: persisted manual recordings add/remove roundtrip */
    OmniDatabase *tdb = (OmniDatabase *)calloc(1, sizeof(OmniDatabase));
    if (tdb && db_init(tdb, "./test_persist_db")) {
        char csv[256] = {0};
        db_set_persisted_recording(tdb, "camA", true);
        db_set_persisted_recording(tdb, "camB", true);
        db_set_persisted_recording(tdb, "camA", true); /* idempotent duplicate */
        db_get_persisted_recordings(tdb, csv, sizeof(csv));
        ASSERT_TRUE(strcmp(csv, "camA,camB") == 0,
                    "Persisted recordings add + deduplicate");
        db_set_persisted_recording(tdb, "camA", false);
        db_get_persisted_recordings(tdb, csv, sizeof(csv));
        ASSERT_TRUE(strcmp(csv, "camB") == 0,
                    "Persisted recordings remove single entry");
        db_set_persisted_recording(tdb, "camB", false);
        db_get_persisted_recordings(tdb, csv, sizeof(csv));
        ASSERT_TRUE(csv[0] == '\0',
                    "Persisted recordings clear all");

        DesktopDockConfig dcfg = { true, 1, 440, true, true, 1 }, dout;
        db_set_dock_config(tdb, &dcfg);
        db_get_dock_config(tdb, &dout);
        ASSERT_TRUE(dout.enabled && dout.edge == 1 && dout.width_px == 440 && dout.reserve_workarea && dout.monitor_index == 1,
                    "DesktopDockConfig SQLite3 persistence roundtrip");
        db_destroy(tdb);
    }
    free(tdb);

    /* 5. H.265 (HEVC) fMP4 init segment generation (hvc1 + hvcC + mvex) */
    const uint8_t fake_vps[4] = { 0x40, 0x01, 0x0C, 0x01 };
    const uint8_t fake_sps[4] = { 0x42, 0x01, 0x01, 0x01 };
    const uint8_t fake_pps[4] = { 0x44, 0x01, 0xC0, 0x73 };
    size_t hevc_len = 0;
    uint8_t *hevc_init = fmp4_build_init_segment_hevc(1920, 1080, fake_vps, 4, fake_sps, 4, fake_pps, 4, &hevc_len);
    bool has_hvc1 = false, has_hvcc = false;
    if (hevc_init && hevc_len > 100) {
        for (size_t i = 0; i + 4 <= hevc_len; i++) {
            if (memcmp(hevc_init + i, "hvc1", 4) == 0) has_hvc1 = true;
            if (memcmp(hevc_init + i, "hvcC", 4) == 0) has_hvcc = true;
        }
    }
    free(hevc_init);
    ASSERT_TRUE(has_hvc1 && has_hvcc, "H.265 HEVC fMP4 init segment contains hvc1 + hvcC");

    /* 6. Offline QR Code SVG generator */
    size_t qr_len = 0;
    char *qr = omni_qr_generate_svg("http://192.168.1.125:8088", &qr_len);
    ASSERT_TRUE(qr != NULL && qr_len > 200 && strstr(qr, "<svg") != NULL && strstr(qr, "viewBox='0 0 33 33'") != NULL,
                "Offline QR Code SVG generation (V2 25+8=33)");
    free(qr);

    /* 7. Zero-alloc reusable fMP4 media segment builder with headroom */
    uint8_t *reuse_buf = NULL;
    size_t reuse_cap = 0, out_len1 = 0, out_len2 = 0;
    const uint8_t fake_nal1[16] = { 0x65, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
    const uint8_t fake_nal2[20] = { 0x41, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9 };
    bool b1 = fmp4_build_media_segment_into(1, 0, fake_nal1, sizeof(fake_nal1), 3000, true, &reuse_buf, &reuse_cap, 10, &out_len1);
    uint8_t *ptr1 = reuse_buf;
    bool b2 = fmp4_build_media_segment_into(2, 3000, fake_nal2, sizeof(fake_nal2), 3000, false, &reuse_buf, &reuse_cap, 10, &out_len2);
    ASSERT_TRUE(b1 && b2 && reuse_buf == ptr1 && out_len1 == 112 + sizeof(fake_nal1) && out_len2 == 112 + sizeof(fake_nal2) &&
                memcmp(reuse_buf + 14, "moof", 4) == 0 && memcmp(reuse_buf + 114, "mdat", 4) == 0 &&
                memcmp(reuse_buf + 122, fake_nal2, sizeof(fake_nal2)) == 0,
                "Zero-alloc fmp4_build_media_segment_into reuses buffer + exact layout");
    free(reuse_buf);

    /* 8. Direct-arena crash-proof fMP4 recorder skips leading P-frames until IDR + handles multi-slice */
    OmniMp4Muxer rmux;
    bool ropen = mp4_muxer_open(&rmux, "./test_arena_rec.mp4", 1280, 720);
    if (ropen) {
        const uint8_t sps_r[4] = { 0x67, 0x42, 0xC0, 0x1F };
        const uint8_t pps_r[4] = { 0x68, 0xCE, 0x3C, 0x80 };
        mp4_muxer_set_sps_pps(&rmux, sps_r, 4, pps_r, 4);
        mp4_muxer_write_nalu(&rmux, fake_nal2, sizeof(fake_nal2), 1000); /* orphan P-frame: skipped */
        bool skipped_p = (rmux.pending_count == 0);
        mp4_muxer_write_nalu(&rmux, fake_nal1, sizeof(fake_nal1), 1033); /* IDR keyframe */
        mp4_muxer_write_nalu(&rmux, fake_nal2, sizeof(fake_nal2), 1033); /* 2nd slice same ts -> 1 tick */
        mp4_muxer_write_nalu(&rmux, fake_nal2, sizeof(fake_nal2), 1066); /* next frame */
        bool cnt_ok = (rmux.pending_count == 3 && rmux.pending[1].duration_ts == 1);
        mp4_muxer_close(&rmux);
        int64_t rsz = omni_file_size("./test_arena_rec.mp4");
        omni_file_delete("./test_arena_rec.mp4");
        ASSERT_TRUE(skipped_p && cnt_ok && rsz > 300,
                    "Direct-arena fMP4 muxer skips leading P-frame + multi-slice + writes valid file");
    } else {
        ASSERT_TRUE(false, "Direct-arena fMP4 muxer open");
    }

    /* 9. Embedded Console ring-buffer logger */
    omni_log_clear();
    omni_log("TEST", "Hello console %d", 42);
    char lbuf[4][OMNI_LOG_LINE_MAX];
    int ln = omni_log_get_lines(lbuf, 4);
    ASSERT_TRUE(ln == 1 && strstr(lbuf[0], "[TEST] Hello console 42") != NULL,
                "Embedded console ring-buffer logger");
    omni_log_clear();

    char exe_p[512] = {0};
    omni_get_executable_path(exe_p, sizeof(exe_p));
    ASSERT_TRUE(exe_p[0] != '\0',
                "omni_get_executable_path returns binary path");
}

int main(void) {
    omni_platform_init();
    test_crypto();
    test_rtsp_url_and_motion();
    test_mp4_muxer();
    test_discovery_onvif_and_s3();
    test_timeline_schedule_thermal_and_hub();
    omni_platform_cleanup();
    printf("========================================\n");
    printf("OmniView-C Test Suite: %d passed, %d failed\n", g_pass, g_fail);
    printf("========================================\n");
    return g_fail == 0 ? 0 : 1;
}
