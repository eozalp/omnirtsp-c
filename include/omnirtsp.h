#ifndef OMNIRTSP_H
#define OMNIRTSP_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OMNIRTSP_VERSION "1.4.0"
#define OMNI_MAX_CAMERAS 64
#define OMNI_MAX_CLIPS 2048
#define OMNI_MAX_ALERTS 512
#define OMNI_MAX_SCHEDULES 64
#define OMNI_MAX_DISCOVERED 128
#define OMNI_MAX_ENDPOINTS 32
#define OMNI_MAX_PRESETS 32

typedef enum {
    RTSP_TRANSPORT_TCP = 0,
    RTSP_TRANSPORT_UDP = 1,
    RTSP_TRANSPORT_AUTO = 2
} RtspTransport;

typedef enum {
    STREAM_QUALITY_MAIN_HD = 0,
    STREAM_QUALITY_SUB_SD = 1
} StreamQuality;

typedef enum {
    MOTION_SEVERITY_LOW = 0,
    MOTION_SEVERITY_MEDIUM = 1,
    MOTION_SEVERITY_HIGH = 2
} MotionSeverity;

typedef enum {
    CLIP_TRIGGER_MANUAL = 0,
    CLIP_TRIGGER_MOTION_ALERT = 1,
    CLIP_TRIGGER_SCHEDULED = 2
} ClipTriggerType;

typedef enum {
    CLOUD_SYNC_LOCAL_ONLY = 0,
    CLOUD_SYNC_PENDING_UPLOAD = 1,
    CLOUD_SYNC_UPLOADING = 2,
    CLOUD_SYNC_SYNCED = 3,
    CLOUD_SYNC_FAILED = 4
} CloudSyncStatus;

typedef enum {
    RECORDING_MODE_CONTINUOUS = 0,
    RECORDING_MODE_MOTION_ONLY = 1,
    RECORDING_MODE_ARMED_ALERT_ONLY = 2
} RecordingMode;

typedef enum {
    CLOUD_PROVIDER_GOOGLE_DRIVE = 0,
    CLOUD_PROVIDER_AWS_S3 = 1,
    CLOUD_PROVIDER_WEBHOOK_REST = 2,
    CLOUD_PROVIDER_FTP_NAS = 3,
    CLOUD_PROVIDER_WEBDAV = 4,
    CLOUD_PROVIDER_SMB_CIFS = 5
} CloudProviderType;

typedef enum {
    LOCAL_DEST_APP_INTERNAL = 0,
    LOCAL_DEST_PUBLIC_MOVIES = 1,
    LOCAL_DEST_CUSTOM_FOLDER = 2
} LocalSaveDestination;

typedef enum {
    NAS_SUB_FTP = 0,
    NAS_SUB_SFTP = 1,
    NAS_SUB_HTTP_GATEWAY = 2
} NasSubProtocol;

typedef enum {
    FOLDER_LAYOUT_FLAT = 0,
    FOLDER_LAYOUT_BY_CAMERA = 1,
    FOLDER_LAYOUT_BY_CAMERA_AND_DATE = 2
} RemoteFolderLayout;

typedef enum {
    SYNC_NET_WIFI_AND_VPN = 0,
    SYNC_NET_WIFI_ONLY = 1,
    SYNC_NET_ALL = 2
} SyncNetworkPolicy;

typedef enum {
    ENDPOINT_TAILSCALE = 0,
    ENDPOINT_WIREGUARD = 1,
    ENDPOINT_ZEROTIER = 2,
    ENDPOINT_VPN_TUNNEL = 3,
    ENDPOINT_WIFI_LAN = 4,
    ENDPOINT_HOTSPOT_USB = 5,
    ENDPOINT_EXTERNAL_TUNNEL = 6,
    ENDPOINT_OTHER = 7
} EndpointKind;

typedef enum {
    HUB_SCOPE_ALL_INTERFACES = 0,
    HUB_SCOPE_VPN_ONLY = 1,
    HUB_SCOPE_LAN_AND_VPN = 2
} HubAccessScope;

typedef enum {
    HUB_PROFILE_AUTO_BEST = 0,
    HUB_PROFILE_TAILSCALE = 1,
    HUB_PROFILE_WIREGUARD_VPN = 2,
    HUB_PROFILE_LOCAL_LAN = 3,
    HUB_PROFILE_HOTSPOT_TETHER = 4,
    HUB_PROFILE_REVERSE_PROXY = 5
} HubConnectionProfile;

typedef enum {
    NODE_ROLE_MASTER_NVR = 0,
    NODE_ROLE_CAMERA_NODE = 1,
    NODE_ROLE_HYBRID_MASTER_NODE = 2
} DeviceNodeRole;

typedef enum {
    THERMAL_NORMAL = 0,
    THERMAL_WARM_THROTTLED = 1,
    THERMAL_HOT_ECO_SAVING = 2,
    THERMAL_CRITICAL_PROTECT = 3
} ThermalGuardLevel;

typedef struct {
    char id[64];
    char name[128];
    char rtsp_url[512];
    char username[128];
    char password[128];
    RtspTransport transport;
    StreamQuality quality;
    bool is_motion_detection_enabled;
    int motion_sensitivity;      /* 1..100 */
    int motion_cooldown_seconds; /* default 10 */
    char location[128];
    bool is_enabled;
    float rotation_degrees;      /* 0..360 */
    int onvif_port;              /* default 80 */
    char ptz_profile_token[128];
    bool is_android_node;
    int node_control_port;       /* default 8555 */
} CameraEntity;

typedef struct {
    int fps;
    int bitrate_kbps;
    char resolution[32];
    char codec[32];
    int64_t latency_ms;
    bool is_live;
    bool is_reconnecting;
    bool is_recording;
    bool is_motion_detected;
    bool has_error;
    char error_message[256];
} StreamTelemetry;

typedef struct {
    char id[64];
    char camera_id[64];
    char camera_name[128];
    int64_t timestamp_ms;
    int duration_seconds;
    float file_size_mb;
    ClipTriggerType trigger_type;
    int motion_score;
    char file_path[512];
    char local_export_uri[512];
    CloudSyncStatus cloud_sync_status;
    char cloud_storage_url[512];
    char cloud_provider[64];
} RecordedClipEntity;

typedef struct {
    char id[64];
    char camera_id[64];
    char camera_name[128];
    int64_t timestamp_ms;
    int motion_level; /* 1..100 */
    MotionSeverity severity;
    char description[256];
    bool is_read;
    char snapshot_path[512];
    char recording_clip_id[64];
} MotionAlertEntity;

typedef struct {
    char id[64];
    char name[128];
    char days_of_week[64];     /* "MON,TUE,WED,THU,FRI,SAT,SUN" */
    int start_hour;            /* 0..23 */
    int start_minute;          /* 0..59 */
    int end_hour;              /* 0..23 */
    int end_minute;            /* 0..59 */
    RecordingMode mode;
    bool is_enabled;
    char target_camera_ids[512]; /* "ALL" or comma-separated IDs */
    bool cloud_backup_on_finish;
} RecordingScheduleEntity;

typedef struct {
    CloudProviderType provider;
    char endpoint_url[512];
    char bucket_or_folder[256];
    char api_key_or_token[512];
    LocalSaveDestination local_save_destination;
    char custom_folder_path[512];
    bool auto_save_to_device_folder;

    /* S3 / MinIO / R2 */
    char s3_access_key[256];
    char s3_secret_key[256];
    char s3_region[64];
    char s3_bucket[128];
    char s3_endpoint[512];

    /* WebDAV */
    char webdav_username[128];
    char webdav_password[128];

    /* NAS / FTP / SFTP / HTTP Gateway */
    NasSubProtocol nas_sub_protocol;
    char nas_host[256];
    int nas_port;
    char nas_remote_path[256];
    char nas_username[128];
    char nas_password[128];

    /* SMB/CIFS */
    char smb_host[256];
    int smb_port;
    char smb_share[128];
    char smb_subfolder[256];
    char smb_workgroup[64];
    char smb_username[128];
    char smb_password[128];

    /* Webhook REST */
    char custom_header_name[128];
    char custom_header_value[512];

    /* Policies & Retention */
    RemoteFolderLayout folder_layout;
    SyncNetworkPolicy network_policy;
    bool auto_sync_recordings;
    bool auto_sync_motion_snapshots;
    bool wifi_only;
    bool retention_enabled;
    int retention_days;
    int retention_hours;
    int retention_minutes;
    int min_free_space_mb;
    bool delete_local_after_upload;
    int upload_retries;

    /* Chunking */
    int chunk_duration_hours;
    int chunk_duration_minutes;
    bool keep_app_alive;
    int64_t last_sync_timestamp_ms;
    bool is_connected;
} CloudConfigEntity;

typedef struct {
    bool is_enabled;
    int port;                  /* default 8088 */
    char username[128];
    char password_salt_hex[64];
    char password_hash_hex[128];
    int password_iterations;   /* default 60000 */
    bool api_key_enabled;
    char api_key_sha256_hex[128];
    bool allow_remote_control;
    HubAccessScope access_scope;
    HubConnectionProfile connection_profile;
    char external_url[512];
    char locale[8];            /* "en" or "tr" */
} RemoteHubConfig;

typedef struct {
    char node_id[64];
    DeviceNodeRole role;
    char node_name[128];
    int rtsp_port;             /* default 8554 */
    int control_port;          /* default 8555 */
    char stream_path[64];      /* default "/live" */
    char username[128];
    char pin_code[64];
    bool require_auth;
    char lens_facing[16];      /* "BACK" / "FRONT" */
    int width;
    int height;
    int fps;
    int bitrate_kbps;
    bool audio_enabled;
    bool thermal_guard_enabled;
    char source_device[256];   /* optional webcam / ffmpeg input / relay rtsp */
} CameraNodeConfig;

typedef struct {
    bool enabled;
    int edge;                  /* 0 = RIGHT, 1 = LEFT, 2 = TOP, 3 = BOTTOM */
    int width_px;              /* 140..800, default 380 */
    bool always_on_top;        /* default true */
    bool reserve_workarea;     /* true = push other desktop windows aside (AppBar/Strut) */
    int monitor_index;         /* 0 = Primary / Monitor 1, 1 = Monitor 2, etc. */
} DesktopDockConfig;

typedef struct {
    char interface_name[64];
    char ip_address[64];
    EndpointKind kind;
    char url[256];
} NetworkEndpoint;

typedef struct {
    char device_name[128];
    int battery_percent;
    bool is_plugged_in;
    int64_t free_storage_mb;
    int64_t total_storage_mb;
    float battery_temp_c;
    int ram_used_percent;
    int64_t uptime_seconds;
    char thermal_status[32];
} HubSystemHealth;

typedef struct {
    char id[64];
    char name[128];
    char ip_address[64];
    int rtsp_port;
    int onvif_port;
    char suggested_rtsp_url[512];
    char brand_hint[64];
    char xaddr[512];
    bool has_onvif;
    bool already_added;
    int latency_ms;
} DiscoveredCamera;

typedef struct {
    char token[128];
    char name[128];
} OnvifPreset;

typedef struct {
    char host[256];
    int port;
    CloudProviderType service_type;
    NasSubProtocol sub_protocol;
    char label[128];
    char interface_hint[64];
    int latency_ms;
} DiscoveredStorageEndpoint;

typedef struct {
    bool success;
    char protocol_label[64];
    char summary[256];
    char details[512];
    int latency_ms;
} StorageConnectionTestResult;

/* Retention & chunk helper functions */
static inline int64_t cloud_config_retention_ms(const CloudConfigEntity *c) {
    if (!c || !c->retention_enabled) return 0;
    int64_t d = (c->retention_days > 0 ? c->retention_days : 0);
    int64_t h = (c->retention_hours > 0 ? c->retention_hours : 0);
    int64_t m = (c->retention_minutes > 0 ? c->retention_minutes : 0);
    return ((d * 24LL + h) * 60LL + m) * 60LL * 1000LL;
}

static inline int64_t cloud_config_chunk_ms(const CloudConfigEntity *c) {
    if (!c) return 5LL * 60LL * 1000LL;
    int h = c->chunk_duration_hours;
    if (h < 0) h = 0;
    if (h > 24) h = 24;
    int m = c->chunk_duration_minutes;
    if (m < 0) m = 0;
    if (m > 59) m = 59;
    int64_t total = ((int64_t)h * 60LL + (int64_t)m) * 60LL * 1000LL;
    if (total < 60000LL) total = 60000LL;
    if (total > 24LL * 60LL * 60LL * 1000LL) total = 24LL * 60LL * 60LL * 1000LL;
    return total;
}

#ifdef __cplusplus
}
#endif

#endif /* OMNIRTSP_H */
