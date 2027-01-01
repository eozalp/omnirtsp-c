#include "omnirtsp.h"
#include "platform.h"
#include "db.h"
#include "rtsp_client.h"
#include "motion.h"
#include "recorder.h"
#include "storage_sync.h"
#include "camera_node.h"
#include "hub_server.h"
#include "desktop_dock.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>

#ifdef OMNI_HAVE_LIBCURL
#include <curl/curl.h>
#endif

#ifdef OMNI_HAVE_LIBSSH2
#include <libssh2.h>
#endif

#ifdef _WIN32
#include <shellapi.h>
#endif

static volatile bool g_keep_running = true;

static void handle_signal(int sig) {
    (void)sig;
    g_keep_running = false;
}

typedef struct {
    OmniDatabase *db;
    RecordingManager *recorder;
    MotionEngine *motion;
    StorageUploadQueue *upload_queue;
} AppCallbacksCtx;

static void on_rtsp_nalu(const char *camera_id, const uint8_t *nalu, size_t len,
                         int64_t pts_ms, void *ud) {
    AppCallbacksCtx *ctx = (AppCallbacksCtx *)ud;
    recorder_on_nalu(ctx->recorder, camera_id, nalu, len, pts_ms);
}

static void on_rtsp_decoded(const char *camera_id, const uint8_t *rgb64x36,
                            const uint8_t *jpeg, size_t jpeg_len, void *ud) {
    AppCallbacksCtx *ctx = (AppCallbacksCtx *)ud;
    CameraEntity cam;
    if (db_get_camera(ctx->db, camera_id, &cam)) {
        motion_process_frame(ctx->motion, &cam, rgb64x36, jpeg, jpeg_len, NULL);
    }
}

static void on_motion_triggered(const CameraEntity *cam, const MotionAlertEntity *alert, void *ud) {
    AppCallbacksCtx *ctx = (AppCallbacksCtx *)ud;
    omni_log("MOTION", "%s (%d%%): %s", cam->name, alert->motion_level, alert->description);
    recorder_start(ctx->recorder, cam->id, CLIP_TRIGGER_MOTION_ALERT, alert->motion_level);
}

static void on_clip_finalized(const RecordedClipEntity *clip, void *ud) {
    AppCallbacksCtx *ctx = (AppCallbacksCtx *)ud;
    omni_log("REC", "Saved %s (%ds, %.2f MB)", clip->camera_name, clip->duration_seconds, clip->file_size_mb);
    CloudConfigEntity cc;
    db_get_cloud_config(ctx->db, &cc);
    if (cc.auto_sync_recordings && ctx->upload_queue) {
        storage_queue_enqueue(ctx->upload_queue, clip->id);
    }
}

static int run_nvr_engine(const char *data_dir, int override_port, bool start_node,
                          bool start_sidebar, bool no_browser, int dock_edge_override, int dock_width_override,
                          const char *tls_cert, const char *tls_key, const char *reset_pass);

#ifdef _WIN32
static SERVICE_STATUS g_svc_status;
static SERVICE_STATUS_HANDLE g_svc_handle = NULL;
static const char *g_svc_data_dir = "./omniview_data";
static int g_svc_port = 0;
static bool g_svc_node = false;
static const char *g_svc_cert = NULL;
static const char *g_svc_key = NULL;

static void WINAPI win_svc_ctrl(DWORD ctrl) {
    if (ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN) {
        g_svc_status.dwCurrentState = SERVICE_STOP_PENDING;
        SetServiceStatus(g_svc_handle, &g_svc_status);
        g_keep_running = false;
    }
}

static void WINAPI win_svc_main(DWORD argc, LPSTR *argv) {
    (void)argc; (void)argv;
    g_svc_handle = RegisterServiceCtrlHandlerA("OmniViewRTSP", win_svc_ctrl);
    if (!g_svc_handle) return;
    memset(&g_svc_status, 0, sizeof(g_svc_status));
    g_svc_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_svc_status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    g_svc_status.dwCurrentState = SERVICE_RUNNING;
    SetServiceStatus(g_svc_handle, &g_svc_status);
    run_nvr_engine(g_svc_data_dir, g_svc_port, g_svc_node, false, true, -1, 0, g_svc_cert, g_svc_key, NULL);
    g_svc_status.dwCurrentState = SERVICE_STOPPED;
    SetServiceStatus(g_svc_handle, &g_svc_status);
}

static bool win_install_service(const char *exe_path) {
    SC_HANDLE scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
    if (!scm) return false;
    char cmd[1024];
    snprintf(cmd, sizeof(cmd), "\"%s\" --service", exe_path);
    SC_HANDLE svc = CreateServiceA(scm, "OmniViewRTSP", "OmniView RTSP NVR Hub",
        SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START,
        SERVICE_ERROR_NORMAL, cmd, NULL, NULL, NULL, NULL, NULL);
    bool ok = (svc != NULL);
    if (svc) CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok;
}
static bool win_remove_service(void) {
    SC_HANDLE scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceA(scm, "OmniViewRTSP", DELETE);
    bool ok = svc && DeleteService(svc);
    if (svc) CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok;
}
#endif

static void print_usage(const char *prog) {
    printf("OmniView RTSP - Production Pure C NVR & Camera Node v%s\n"
           "Usage: %s [options]\n"
           "  --data-dir <path>      Data/recordings directory (default: ./omniview_data)\n"
           "  --port <port>          Remote Hub HTTP/HTTPS port (default: 8088)\n"
           "  --node                 Also start Camera Node RTSP (8554) & Control (8555)\n"
           "  --sidebar              Launch Always-on-Top Desktop Dock Sidebar (reserves screen edge)\n"
           "  --no-browser           Start silently in tray without auto-opening browser\n"
           "  --dock-edge l|r|t|b    Screen edge for Desktop Sidebar: left, right, top, bottom\n"
           "  --dock-width <px>      Size in pixels for Desktop Sidebar (140-800, default: 380)\n"
           "  --tls-cert <pem>       Enable HTTPS/WSS with PEM certificate\n"
           "  --tls-key <pem>        TLS private key PEM\n"
           "  --reset-password <p>   Set Remote Hub admin password\n"
#ifdef _WIN32
           "  --install-service      Register as Windows Service (auto-start)\n"
           "  --remove-service       Uninstall Windows Service\n"
#endif
           "  --help                 Show this help\n",
           OMNIRTSP_VERSION, prog);
}

int main(int argc, char **argv) {
    const char *data_dir = "./omniview_data";
    const char *tls_cert = NULL, *tls_key = NULL, *reset_pass = NULL;
    int override_port = 0;
    bool start_node = false;
    bool start_sidebar = false;
    bool no_browser = false;
    int dock_edge_override = -1;
    int dock_width_override = 0;
#ifdef _WIN32
    bool run_as_service = false;
#endif

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
#ifdef _WIN32
            if (AttachConsole(ATTACH_PARENT_PROCESS)) { freopen("CONOUT$", "w", stdout); }
#endif
            print_usage(argv[0]); return 0;
        } else if (strcmp(argv[i], "--data-dir") == 0 && i + 1 < argc) data_dir = argv[++i];
        else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) override_port = atoi(argv[++i]);
        else if (strcmp(argv[i], "--node") == 0) start_node = true;
        else if (strcmp(argv[i], "--sidebar") == 0) start_sidebar = true;
        else if (strcmp(argv[i], "--no-browser") == 0) no_browser = true;
        else if (strcmp(argv[i], "--dock-edge") == 0 && i + 1 < argc) {
            const char *ev = argv[++i];
            if (omni_strcasecmp(ev, "left") == 0 || omni_strcasecmp(ev, "l") == 0) dock_edge_override = 1;
            else if (omni_strcasecmp(ev, "top") == 0 || omni_strcasecmp(ev, "t") == 0) dock_edge_override = 2;
            else if (omni_strcasecmp(ev, "bottom") == 0 || omni_strcasecmp(ev, "b") == 0) dock_edge_override = 3;
            else dock_edge_override = 0;
        } else if (strcmp(argv[i], "--dock-width") == 0 && i + 1 < argc) {
            dock_width_override = atoi(argv[++i]);
        }
        else if (strcmp(argv[i], "--tls-cert") == 0 && i + 1 < argc) tls_cert = argv[++i];
        else if (strcmp(argv[i], "--tls-key") == 0 && i + 1 < argc) tls_key = argv[++i];
        else if (strcmp(argv[i], "--reset-password") == 0 && i + 1 < argc) reset_pass = argv[++i];
#ifdef _WIN32
        else if (strcmp(argv[i], "--service") == 0) run_as_service = true;
        else if (strcmp(argv[i], "--install-service") == 0) {
            if (AttachConsole(ATTACH_PARENT_PROCESS)) { freopen("CONOUT$", "w", stdout); }
            printf("%s\n", win_install_service(argv[0]) ? "Installed Windows Service 'OmniViewRTSP'" : "Failed (run as Administrator)");
            return 0;
        } else if (strcmp(argv[i], "--remove-service") == 0) {
            if (AttachConsole(ATTACH_PARENT_PROCESS)) { freopen("CONOUT$", "w", stdout); }
            printf("%s\n", win_remove_service() ? "Removed Windows Service 'OmniViewRTSP'" : "Failed (run as Administrator)");
            return 0;
        }
#endif
    }

#ifdef _WIN32
    if (run_as_service) {
        g_svc_data_dir = data_dir; g_svc_port = override_port;
        g_svc_node = start_node; g_svc_cert = tls_cert; g_svc_key = tls_key;
        SERVICE_TABLE_ENTRYA tbl[] = {
            { "OmniViewRTSP", win_svc_main },
            { NULL, NULL }
        };
        return StartServiceCtrlDispatcherA(tbl) ? 0 : 1;
    }
#endif
    return run_nvr_engine(data_dir, override_port, start_node, start_sidebar, no_browser,
                          dock_edge_override, dock_width_override, tls_cert, tls_key, reset_pass);
}

static int run_nvr_engine(const char *data_dir, int override_port, bool start_node,
                          bool start_sidebar, bool no_browser, int dock_edge_override, int dock_width_override,
                          const char *tls_cert, const char *tls_key, const char *reset_pass) {

    if (!omni_platform_init()) { fprintf(stderr, "Platform init failed\n"); return 1; }
#ifdef OMNI_HAVE_LIBCURL
    curl_global_init(CURL_GLOBAL_DEFAULT);
#endif
#ifdef OMNI_HAVE_LIBSSH2
    libssh2_init(0);
#endif

    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    OmniDatabase *db = (OmniDatabase *)calloc(1, sizeof(OmniDatabase));
    RtspStreamManager *rtsp = (RtspStreamManager *)calloc(1, sizeof(RtspStreamManager));
    MotionEngine *motion = (MotionEngine *)calloc(1, sizeof(MotionEngine));
    RecordingManager *recorder = (RecordingManager *)calloc(1, sizeof(RecordingManager));
    CameraNodeServer *node = (CameraNodeServer *)calloc(1, sizeof(CameraNodeServer));
    StorageUploadQueue *uqueue = (StorageUploadQueue *)calloc(1, sizeof(StorageUploadQueue));
    RemoteHubServer *hub = (RemoteHubServer *)calloc(1, sizeof(RemoteHubServer));
    DesktopDock *dock = (DesktopDock *)calloc(1, sizeof(DesktopDock));
    if (!db || !rtsp || !motion || !recorder || !node || !uqueue || !hub || !dock) {
        fprintf(stderr, "Out of memory\n"); return 1;
    }

    db_init(db, data_dir);

    RemoteHubConfig hcfg;
    db_get_hub_config(db, &hcfg);
    if (override_port > 0) hcfg.port = override_port;
    if (reset_pass && reset_pass[0]) db_set_hub_password(&hcfg, reset_pass);
    db_set_hub_config(db, &hcfg);

    rtsp_manager_init(rtsp);
    motion_init(motion, db);
    recorder_init(recorder, db, rtsp);
    camera_node_init(node, db);
    storage_queue_init(uqueue, db);

    AppCallbacksCtx cb_ctx = { db, recorder, motion, uqueue };
    rtsp_manager_set_callbacks(rtsp, on_rtsp_nalu, &cb_ctx, on_rtsp_decoded, &cb_ctx);
    motion_set_callback(motion, on_motion_triggered, &cb_ctx);
    recorder_set_clip_callback(recorder, on_clip_finalized, &cb_ctx);

    CameraEntity *cams = (CameraEntity *)calloc(OMNI_MAX_CAMERAS, sizeof(CameraEntity));
    int cam_n = cams ? db_get_cameras(db, cams, OMNI_MAX_CAMERAS) : 0;
    for (int i = 0; i < cam_n; i++) rtsp_manager_sync_camera(rtsp, &cams[i]);
    free(cams);
    recorder_start_scheduler(recorder);

    /* Auto-resume persisted manual recordings from before restart/reboot */
    char rec_csv[2048] = {0};
    db_get_persisted_recordings(db, rec_csv, sizeof(rec_csv));
    if (rec_csv[0]) {
        const char *p = rec_csv;
        while (*p) {
            while (*p == ',' || *p == ' ') p++;
            if (!*p) break;
            const char *end = p;
            while (*end && *end != ',') end++;
            char cid[64] = {0};
            size_t l = (size_t)(end - p);
            if (l >= sizeof(cid)) l = sizeof(cid) - 1;
            memcpy(cid, p, l);
            if (cid[0] && recorder_start(recorder, cid, CLIP_TRIGGER_MANUAL, 0)) {
                omni_log("REC", "Auto-resumed recording for camera '%s'", cid);
            }
            p = (*end == ',') ? (end + 1) : end;
        }
    }

    CameraNodeConfig ncfg;
    db_get_node_config(db, &ncfg);
    if (start_node || ncfg.role != NODE_ROLE_MASTER_NVR) {
        if (camera_node_start(node)) {
            omni_log("NODE", "RTSP Node listening on :%d%s (Control :%d)",
                     ncfg.rtsp_port, ncfg.stream_path, ncfg.control_port);
        }
    }

    hub_server_init(hub, db, rtsp, recorder, motion, node, uqueue);
    desktop_dock_init(dock, db, hcfg.port);
    hub->dock = dock;
    desktop_tray_start(dock, &hub->shutdown_requested);
    if (tls_cert && tls_key) {
        if (hub_server_enable_tls(hub, tls_cert, tls_key)) omni_log("TLS", "HTTPS/WSS enabled");
        else omni_log("TLS", "Failed to load %s / %s", tls_cert, tls_key);
    }
    if (!hub_server_start(hub)) {
        omni_log("ERR", "Failed to bind Hub server on port %d", hcfg.port);
        return 1;
    }

    DesktopDockConfig dcfg;
    db_get_dock_config(db, &dcfg);
    if (start_sidebar) dcfg.enabled = true;
    if (dock_edge_override >= 0) dcfg.edge = dock_edge_override;
    if (dock_width_override >= 140 && dock_width_override <= 800) dcfg.width_px = dock_width_override;
    if (start_sidebar || dock_edge_override >= 0 || dock_width_override > 0) db_set_dock_config(db, &dcfg);
    if (dcfg.enabled && desktop_dock_is_supported()) {
        if (desktop_dock_start(dock, &dcfg)) {
            const char *en[] = { "RIGHT", "LEFT", "TOP", "BOTTOM" };
            omni_log("DOCK", "Desktop Sidebar docked on %s edge (%dpx, reserve=%s, topmost=%s)",
                     en[dcfg.edge & 3], dcfg.width_px,
                     dcfg.reserve_workarea ? "ON" : "OFF", dcfg.always_on_top ? "ON" : "OFF");
        }
    }

    NetworkEndpoint eps[OMNI_MAX_ENDPOINTS];
    int ep_n = omni_enumerate_endpoints(hcfg.port, hcfg.external_url, eps, OMNI_MAX_ENDPOINTS);
    omni_log("SYS", "OmniView RTSP Pure-C NVR v%s started (%s, %s, %d workers)",
             OMNIRTSP_VERSION, db_using_sqlite(db) ? "SQLite3-WAL" : "Memory",
             hub->tls_enabled ? "HTTPS/WSS" : "HTTP/WS", HUB_POOL_WORKERS);
    omni_log("SYS", "Live Video: WebSocket fMP4 (MSE)%s | Login: %s",
             media_decoder_available() ? " + Native libav/JPEG" : "", hcfg.username);
    for (int i = 0; i < ep_n; i++) omni_log("NET", "Web UI: %s (%s)", eps[i].url, eps[i].interface_name);

#ifdef _WIN32
    if (!no_browser && !dcfg.enabled) {
        char open_url[128];
        snprintf(open_url, sizeof(open_url), "http://127.0.0.1:%d/", hcfg.port);
        ShellExecuteA(NULL, "open", open_url, NULL, NULL, SW_SHOWNORMAL);
    }
#else
    (void)no_browser;
#endif

    while (g_keep_running && !hub->shutdown_requested) omni_sleep_ms(500);

    omni_log("SYS", "Stopping Hub, restoring desktop dock, flushing fMP4 writers...");
    desktop_dock_destroy(dock);
    hub_server_destroy(hub);
    camera_node_destroy(node);
    recorder_destroy(recorder);
    storage_queue_destroy(uqueue);
    rtsp_manager_destroy(rtsp);
    motion_destroy(motion);
    db_destroy(db);
    free(dock); free(hub); free(uqueue); free(node); free(recorder); free(motion); free(rtsp); free(db);
#ifdef OMNI_HAVE_LIBSSH2
    libssh2_exit();
#endif
#ifdef OMNI_HAVE_LIBCURL
    curl_global_cleanup();
#endif
    omni_platform_cleanup();
    printf("[SHUTDOWN] Clean exit complete.\n");
    return 0;
}
