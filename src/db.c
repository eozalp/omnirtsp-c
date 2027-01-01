#include "db.h"
#include "crypto.h"
#include "json_util.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void db_set_hub_password(RemoteHubConfig *hub, const char *plain_password) {
    uint8_t salt[16];
    omni_random_bytes(salt, sizeof(salt));
    omni_hex_encode(salt, sizeof(salt), hub->password_salt_hex);
    if (hub->password_iterations < 10000) hub->password_iterations = 60000;
    uint8_t dk[32];
    omni_pbkdf2_hmac_sha256((const uint8_t *)plain_password, strlen(plain_password),
                            salt, sizeof(salt), hub->password_iterations, dk, sizeof(dk));
    omni_hex_encode(dk, sizeof(dk), hub->password_hash_hex);
}

bool db_verify_hub_password(const RemoteHubConfig *hub, const char *plain_password) {
    if (!hub || !plain_password || !hub->password_salt_hex[0] || !hub->password_hash_hex[0])
        return false;
    uint8_t salt[32];
    size_t slen = omni_hex_decode(hub->password_salt_hex, salt, sizeof(salt));
    uint8_t expected[32];
    size_t elen = omni_hex_decode(hub->password_hash_hex, expected, sizeof(expected));
    if (slen == 0 || elen != 32) return false;
    uint8_t actual[32];
    int iters = hub->password_iterations > 0 ? hub->password_iterations : 60000;
    omni_pbkdf2_hmac_sha256((const uint8_t *)plain_password, strlen(plain_password),
                            salt, slen, iters, actual, sizeof(actual));
    return omni_ct_equal(actual, expected, 32);
}

static void db_set_defaults(OmniDatabase *db) {
    memset(&db->cloud, 0, sizeof(db->cloud));
    db->cloud.provider = CLOUD_PROVIDER_AWS_S3;
    omni_strlcpy(db->cloud.bucket_or_folder, "OmniView-RTSP-Clips", sizeof(db->cloud.bucket_or_folder));
    db->cloud.local_save_destination = LOCAL_DEST_APP_INTERNAL;
    db->cloud.auto_save_to_device_folder = true;
    omni_strlcpy(db->cloud.s3_region, "us-east-1", sizeof(db->cloud.s3_region));
    omni_strlcpy(db->cloud.s3_bucket, "omniview-recordings", sizeof(db->cloud.s3_bucket));
    omni_strlcpy(db->cloud.s3_endpoint, "https://s3.amazonaws.com", sizeof(db->cloud.s3_endpoint));
    db->cloud.nas_sub_protocol = NAS_SUB_FTP;
    db->cloud.nas_port = 21;
    omni_strlcpy(db->cloud.nas_remote_path, "/OmniView", sizeof(db->cloud.nas_remote_path));
    db->cloud.smb_port = 445;
    omni_strlcpy(db->cloud.smb_share, "recordings", sizeof(db->cloud.smb_share));
    omni_strlcpy(db->cloud.smb_subfolder, "OmniView", sizeof(db->cloud.smb_subfolder));
    omni_strlcpy(db->cloud.smb_workgroup, "WORKGROUP", sizeof(db->cloud.smb_workgroup));
    omni_strlcpy(db->cloud.custom_header_name, "Authorization", sizeof(db->cloud.custom_header_name));
    db->cloud.folder_layout = FOLDER_LAYOUT_BY_CAMERA_AND_DATE;
    db->cloud.network_policy = SYNC_NET_WIFI_AND_VPN;
    db->cloud.retention_enabled = true;
    db->cloud.retention_days = 3;
    db->cloud.min_free_space_mb = 512;
    db->cloud.upload_retries = 2;
    db->cloud.chunk_duration_hours = 0;
    db->cloud.chunk_duration_minutes = 5;
    db->cloud.keep_app_alive = true;

    memset(&db->hub, 0, sizeof(db->hub));
    db->hub.is_enabled = true;
    db->hub.port = 8088;
    omni_strlcpy(db->hub.username, "admin", sizeof(db->hub.username));
    db->hub.password_iterations = 60000;
    db_set_hub_password(&db->hub, "omniview");
    db->hub.allow_remote_control = true;
    db->hub.access_scope = HUB_SCOPE_ALL_INTERFACES;
    db->hub.connection_profile = HUB_PROFILE_AUTO_BEST;
    omni_strlcpy(db->hub.locale, "en", sizeof(db->hub.locale));

    memset(&db->node, 0, sizeof(db->node));
    omni_uuid_v4(db->node.node_id);
    db->node.role = NODE_ROLE_MASTER_NVR;
    omni_strlcpy(db->node.node_name, "OmniCam-C Node", sizeof(db->node.node_name));
    db->node.rtsp_port = 8554;
    db->node.control_port = 8555;
    omni_strlcpy(db->node.stream_path, "/live", sizeof(db->node.stream_path));
    omni_strlcpy(db->node.username, "omniview", sizeof(db->node.username));
    omni_strlcpy(db->node.lens_facing, "BACK", sizeof(db->node.lens_facing));
    db->node.width = 1280;
    db->node.height = 720;
    db->node.fps = 20;
    db->node.bitrate_kbps = 1500;
    db->node.thermal_guard_enabled = true;
}

bool db_using_sqlite(const OmniDatabase *db) {
#ifdef OMNI_HAVE_SQLITE3
    return db && db->sql != NULL;
#else
    (void)db;
    return false;
#endif
}

#ifdef OMNI_HAVE_SQLITE3
static const char *SQL_SCHEMA =
    "PRAGMA journal_mode=WAL;"
    "PRAGMA synchronous=NORMAL;"
    "PRAGMA cache_size=-2000;"
    "PRAGMA temp_store=MEMORY;"
    "PRAGMA busy_timeout=5000;"
    "CREATE TABLE IF NOT EXISTS cameras ("
    " id TEXT PRIMARY KEY, name TEXT, rtsp_url TEXT, username TEXT, password TEXT,"
    " transport INTEGER, quality INTEGER, motion_enabled INTEGER, motion_sens INTEGER,"
    " motion_cooldown INTEGER, location TEXT, is_enabled INTEGER, rotation REAL,"
    " onvif_port INTEGER, ptz_profile TEXT, is_node INTEGER, node_ctrl_port INTEGER);"
    "CREATE TABLE IF NOT EXISTS clips ("
    " id TEXT PRIMARY KEY, camera_id TEXT, camera_name TEXT, timestamp_ms INTEGER,"
    " duration_s INTEGER, file_size_mb REAL, trigger_type INTEGER, motion_score INTEGER,"
    " file_path TEXT, local_export_uri TEXT, sync_status INTEGER, cloud_url TEXT, cloud_provider TEXT);"
    "CREATE INDEX IF NOT EXISTS idx_clips_ts ON clips(timestamp_ms DESC);"
    "CREATE INDEX IF NOT EXISTS idx_clips_cam ON clips(camera_id, timestamp_ms DESC);"
    "CREATE TABLE IF NOT EXISTS alerts ("
    " id TEXT PRIMARY KEY, camera_id TEXT, camera_name TEXT, timestamp_ms INTEGER,"
    " motion_level INTEGER, severity INTEGER, description TEXT, is_read INTEGER,"
    " snapshot_path TEXT, clip_id TEXT);"
    "CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(timestamp_ms DESC);"
    "CREATE TABLE IF NOT EXISTS schedules ("
    " id TEXT PRIMARY KEY, name TEXT, days_of_week TEXT, start_h INTEGER, start_m INTEGER,"
    " end_h INTEGER, end_m INTEGER, mode INTEGER, is_enabled INTEGER,"
    " target_cameras TEXT, cloud_backup INTEGER);"
    "CREATE TABLE IF NOT EXISTS kv_config (k TEXT PRIMARY KEY, v BLOB);";

static void sql_save_kv(sqlite3 *sql, const char *key, const void *blob, int len) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(sql, "INSERT OR REPLACE INTO kv_config(k,v) VALUES(?,?);", -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, key, -1, SQLITE_STATIC);
        sqlite3_bind_blob(st, 2, blob, len, SQLITE_TRANSIENT);
        sqlite3_step(st);
        sqlite3_finalize(st);
    }
}

static bool sql_load_kv(sqlite3 *sql, const char *key, void *out, int expected_len) {
    sqlite3_stmt *st = NULL;
    bool ok = false;
    if (sqlite3_prepare_v2(sql, "SELECT v FROM kv_config WHERE k=?;", -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, key, -1, SQLITE_STATIC);
        if (sqlite3_step(st) == SQLITE_ROW) {
            const void *blob = sqlite3_column_blob(st, 0);
            int blen = sqlite3_column_bytes(st, 0);
            if (blob && blen == expected_len) {
                memcpy(out, blob, (size_t)expected_len);
                ok = true;
            }
        }
        sqlite3_finalize(st);
    }
    return ok;
}

static void col_str(sqlite3_stmt *st, int col, char *dst, size_t cap) {
    const unsigned char *t = sqlite3_column_text(st, col);
    omni_strlcpy(dst, t ? (const char *)t : "", cap);
}

static void sql_upsert_camera(sqlite3 *sql, const CameraEntity *c) {
    sqlite3_stmt *st = NULL;
    const char *q =
        "INSERT OR REPLACE INTO cameras VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?);";
    if (sqlite3_prepare_v2(sql, q, -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, c->id, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 2, c->name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 3, c->rtsp_url, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 4, c->username, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 5, c->password, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(st, 6, c->transport);
        sqlite3_bind_int(st, 7, c->quality);
        sqlite3_bind_int(st, 8, c->is_motion_detection_enabled ? 1 : 0);
        sqlite3_bind_int(st, 9, c->motion_sensitivity);
        sqlite3_bind_int(st, 10, c->motion_cooldown_seconds);
        sqlite3_bind_text(st, 11, c->location, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(st, 12, c->is_enabled ? 1 : 0);
        sqlite3_bind_double(st, 13, c->rotation_degrees);
        sqlite3_bind_int(st, 14, c->onvif_port);
        sqlite3_bind_text(st, 15, c->ptz_profile_token, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(st, 16, c->is_android_node ? 1 : 0);
        sqlite3_bind_int(st, 17, c->node_control_port);
        sqlite3_step(st);
        sqlite3_finalize(st);
    }
}

static void sql_upsert_clip(sqlite3 *sql, const RecordedClipEntity *cl) {
    sqlite3_stmt *st = NULL;
    const char *q =
        "INSERT OR REPLACE INTO clips VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?);";
    if (sqlite3_prepare_v2(sql, q, -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, cl->id, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 2, cl->camera_id, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 3, cl->camera_name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 4, cl->timestamp_ms);
        sqlite3_bind_int(st, 5, cl->duration_seconds);
        sqlite3_bind_double(st, 6, cl->file_size_mb);
        sqlite3_bind_int(st, 7, cl->trigger_type);
        sqlite3_bind_int(st, 8, cl->motion_score);
        sqlite3_bind_text(st, 9, cl->file_path, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 10, cl->local_export_uri, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(st, 11, cl->cloud_sync_status);
        sqlite3_bind_text(st, 12, cl->cloud_storage_url, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 13, cl->cloud_provider, -1, SQLITE_TRANSIENT);
        sqlite3_step(st);
        sqlite3_finalize(st);
    }
}

static void sql_upsert_alert(sqlite3 *sql, const MotionAlertEntity *a) {
    sqlite3_stmt *st = NULL;
    const char *q = "INSERT OR REPLACE INTO alerts VALUES(?,?,?,?,?,?,?,?,?,?);";
    if (sqlite3_prepare_v2(sql, q, -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, a->id, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 2, a->camera_id, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 3, a->camera_name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 4, a->timestamp_ms);
        sqlite3_bind_int(st, 5, a->motion_level);
        sqlite3_bind_int(st, 6, a->severity);
        sqlite3_bind_text(st, 7, a->description, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(st, 8, a->is_read ? 1 : 0);
        sqlite3_bind_text(st, 9, a->snapshot_path, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 10, a->recording_clip_id, -1, SQLITE_TRANSIENT);
        sqlite3_step(st);
        sqlite3_finalize(st);
    }
}

static void sql_upsert_schedule(sqlite3 *sql, const RecordingScheduleEntity *s) {
    sqlite3_stmt *st = NULL;
    const char *q = "INSERT OR REPLACE INTO schedules VALUES(?,?,?,?,?,?,?,?,?,?,?);";
    if (sqlite3_prepare_v2(sql, q, -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, s->id, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 2, s->name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 3, s->days_of_week, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(st, 4, s->start_hour);
        sqlite3_bind_int(st, 5, s->start_minute);
        sqlite3_bind_int(st, 6, s->end_hour);
        sqlite3_bind_int(st, 7, s->end_minute);
        sqlite3_bind_int(st, 8, s->mode);
        sqlite3_bind_int(st, 9, s->is_enabled ? 1 : 0);
        sqlite3_bind_text(st, 10, s->target_camera_ids, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(st, 11, s->cloud_backup_on_finish ? 1 : 0);
        sqlite3_step(st);
        sqlite3_finalize(st);
    }
}
#endif

bool db_init(OmniDatabase *db, const char *data_dir) {
    memset(db, 0, sizeof(*db));
    omni_mutex_init(&db->lock);
    omni_strlcpy(db->data_dir, data_dir && data_dir[0] ? data_dir : "./omniview_data", sizeof(db->data_dir));
    snprintf(db->db_file, sizeof(db->db_file), "%s%comniview_db.json", db->data_dir, OMNI_PATH_SEP);
    snprintf(db->sqlite_file, sizeof(db->sqlite_file), "%s%comniview.db", db->data_dir, OMNI_PATH_SEP);
    snprintf(db->recordings_dir, sizeof(db->recordings_dir), "%s%crecordings", db->data_dir, OMNI_PATH_SEP);
    snprintf(db->snapshots_dir, sizeof(db->snapshots_dir), "%s%csnapshots", db->data_dir, OMNI_PATH_SEP);
    omni_mkdir_p(db->data_dir);
    omni_mkdir_p(db->recordings_dir);
    omni_mkdir_p(db->snapshots_dir);
    db_set_defaults(db);

#ifdef OMNI_HAVE_SQLITE3
    if (sqlite3_open(db->sqlite_file, &db->sql) == SQLITE_OK) {
        sqlite3_exec(db->sql, SQL_SCHEMA, NULL, NULL, NULL);
        bool had_hub = sql_load_kv(db->sql, "hub", &db->hub, (int)sizeof(db->hub));
        if (!sql_load_kv(db->sql, "cloud", &db->cloud, (int)sizeof(db->cloud))) {
            sql_save_kv(db->sql, "cloud", &db->cloud, (int)sizeof(db->cloud));
        }
        if (!had_hub) {
            sql_save_kv(db->sql, "hub", &db->hub, (int)sizeof(db->hub));
        }
        if (!sql_load_kv(db->sql, "node", &db->node, (int)sizeof(db->node))) {
            sql_save_kv(db->sql, "node", &db->node, (int)sizeof(db->node));
        }
        if (!sql_load_kv(db->sql, "dock", &db->dock, (int)sizeof(db->dock))) {
            db->dock.enabled = false;
            db->dock.edge = 0; /* RIGHT */
            db->dock.width_px = 380;
            db->dock.always_on_top = true;
            db->dock.reserve_workarea = true;
            sql_save_kv(db->sql, "dock", &db->dock, (int)sizeof(db->dock));
        }
        return true;
    }
    if (db->sql) { sqlite3_close(db->sql); db->sql = NULL; }
#endif
    /* Allocate in-memory fallback arrays ONLY when SQLite3 is not active */
    db->cameras   = (CameraEntity *)calloc(OMNI_MAX_CAMERAS, sizeof(CameraEntity));
    db->clips     = (RecordedClipEntity *)calloc(OMNI_MAX_CLIPS, sizeof(RecordedClipEntity));
    db->alerts    = (MotionAlertEntity *)calloc(OMNI_MAX_ALERTS, sizeof(MotionAlertEntity));
    db->schedules = (RecordingScheduleEntity *)calloc(OMNI_MAX_SCHEDULES, sizeof(RecordingScheduleEntity));
    return true;
}

void db_destroy(OmniDatabase *db) {
#ifdef OMNI_HAVE_SQLITE3
    if (db->sql) {
        sqlite3_close(db->sql);
        db->sql = NULL;
    }
#endif
    free(db->cameras);   db->cameras = NULL;
    free(db->clips);     db->clips = NULL;
    free(db->alerts);    db->alerts = NULL;
    free(db->schedules); db->schedules = NULL;
    omni_mutex_destroy(&db->lock);
}

bool db_save(OmniDatabase *db) { (void)db; return true; }
bool db_load(OmniDatabase *db) { (void)db; return true; }

/* ==================== CAMERAS ==================== */
int db_get_cameras(OmniDatabase *db, CameraEntity *out, int max_count) {
    omni_mutex_lock(&db->lock);
    int n = 0;
#ifdef OMNI_HAVE_SQLITE3
    if (db->sql) {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(db->sql, "SELECT * FROM cameras ORDER BY name ASC;", -1, &st, NULL) == SQLITE_OK) {
            while (n < max_count && sqlite3_step(st) == SQLITE_ROW) {
                CameraEntity *c = &out[n++];
                memset(c, 0, sizeof(*c));
                col_str(st, 0, c->id, sizeof(c->id));
                col_str(st, 1, c->name, sizeof(c->name));
                col_str(st, 2, c->rtsp_url, sizeof(c->rtsp_url));
                col_str(st, 3, c->username, sizeof(c->username));
                col_str(st, 4, c->password, sizeof(c->password));
                c->transport = (RtspTransport)sqlite3_column_int(st, 5);
                c->quality = (StreamQuality)sqlite3_column_int(st, 6);
                c->is_motion_detection_enabled = sqlite3_column_int(st, 7) != 0;
                c->motion_sensitivity = sqlite3_column_int(st, 8);
                c->motion_cooldown_seconds = sqlite3_column_int(st, 9);
                col_str(st, 10, c->location, sizeof(c->location));
                c->is_enabled = sqlite3_column_int(st, 11) != 0;
                c->rotation_degrees = (float)sqlite3_column_double(st, 12);
                c->onvif_port = sqlite3_column_int(st, 13);
                col_str(st, 14, c->ptz_profile_token, sizeof(c->ptz_profile_token));
                c->is_android_node = sqlite3_column_int(st, 15) != 0;
                c->node_control_port = sqlite3_column_int(st, 16);
            }
            sqlite3_finalize(st);
        }
        omni_mutex_unlock(&db->lock);
        return n;
    }
#endif
    n = db->camera_count < max_count ? db->camera_count : max_count;
    memcpy(out, db->cameras, (size_t)n * sizeof(CameraEntity));
    omni_mutex_unlock(&db->lock);
    return n;
}

bool db_get_camera(OmniDatabase *db, const char *id, CameraEntity *out) {
    omni_mutex_lock(&db->lock);
#ifdef OMNI_HAVE_SQLITE3
    if (db->sql) {
        sqlite3_stmt *st = NULL;
        bool found = false;
        if (sqlite3_prepare_v2(db->sql, "SELECT * FROM cameras WHERE id=?;", -1, &st, NULL) == SQLITE_OK) {
            sqlite3_bind_text(st, 1, id, -1, SQLITE_TRANSIENT);
            if (sqlite3_step(st) == SQLITE_ROW) {
                found = true;
                if (out) {
                    memset(out, 0, sizeof(*out));
                    col_str(st, 0, out->id, sizeof(out->id));
                    col_str(st, 1, out->name, sizeof(out->name));
                    col_str(st, 2, out->rtsp_url, sizeof(out->rtsp_url));
                    col_str(st, 3, out->username, sizeof(out->username));
                    col_str(st, 4, out->password, sizeof(out->password));
                    out->transport = (RtspTransport)sqlite3_column_int(st, 5);
                    out->quality = (StreamQuality)sqlite3_column_int(st, 6);
                    out->is_motion_detection_enabled = sqlite3_column_int(st, 7) != 0;
                    out->motion_sensitivity = sqlite3_column_int(st, 8);
                    out->motion_cooldown_seconds = sqlite3_column_int(st, 9);
                    col_str(st, 10, out->location, sizeof(out->location));
                    out->is_enabled = sqlite3_column_int(st, 11) != 0;
                    out->rotation_degrees = (float)sqlite3_column_double(st, 12);
                    out->onvif_port = sqlite3_column_int(st, 13);
                    col_str(st, 14, out->ptz_profile_token, sizeof(out->ptz_profile_token));
                    out->is_android_node = sqlite3_column_int(st, 15) != 0;
                    out->node_control_port = sqlite3_column_int(st, 16);
                }
            }
            sqlite3_finalize(st);
        }
        omni_mutex_unlock(&db->lock);
        return found;
    }
#endif
    for (int i = 0; i < db->camera_count; i++) {
        if (strcmp(db->cameras[i].id, id) == 0) {
            if (out) *out = db->cameras[i];
            omni_mutex_unlock(&db->lock);
            return true;
        }
    }
    omni_mutex_unlock(&db->lock);
    return false;
}

bool db_upsert_camera(OmniDatabase *db, const CameraEntity *cam) {
    omni_mutex_lock(&db->lock);
#ifdef OMNI_HAVE_SQLITE3
    if (db->sql) {
        sql_upsert_camera(db->sql, cam);
        omni_mutex_unlock(&db->lock);
        return true;
    }
#endif
    for (int i = 0; i < db->camera_count; i++) {
        if (strcmp(db->cameras[i].id, cam->id) == 0) {
            db->cameras[i] = *cam;
            omni_mutex_unlock(&db->lock);
            return true;
        }
    }
    if (db->camera_count < OMNI_MAX_CAMERAS) db->cameras[db->camera_count++] = *cam;
    omni_mutex_unlock(&db->lock);
    return true;
}

bool db_delete_camera(OmniDatabase *db, const char *id) {
    omni_mutex_lock(&db->lock);
#ifdef OMNI_HAVE_SQLITE3
    if (db->sql) {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(db->sql, "DELETE FROM cameras WHERE id=?;", -1, &st, NULL) == SQLITE_OK) {
            sqlite3_bind_text(st, 1, id, -1, SQLITE_TRANSIENT);
            sqlite3_step(st);
            sqlite3_finalize(st);
        }
        omni_mutex_unlock(&db->lock);
        return true;
    }
#endif
    for (int i = 0; i < db->camera_count; i++) {
        if (strcmp(db->cameras[i].id, id) == 0) {
            memmove(&db->cameras[i], &db->cameras[i+1],
                    (size_t)(db->camera_count - i - 1) * sizeof(CameraEntity));
            db->camera_count--;
            break;
        }
    }
    omni_mutex_unlock(&db->lock);
    return true;
}

/* ==================== CLIPS ==================== */
int db_get_clips(OmniDatabase *db, const char *camera_id_filter,
                 RecordedClipEntity *out, int max_count) {
    omni_mutex_lock(&db->lock);
    int n = 0;
#ifdef OMNI_HAVE_SQLITE3
    if (db->sql) {
        sqlite3_stmt *st = NULL;
        const char *q = (camera_id_filter && camera_id_filter[0])
            ? "SELECT * FROM clips WHERE camera_id=? ORDER BY timestamp_ms DESC LIMIT ?;"
            : "SELECT * FROM clips ORDER BY timestamp_ms DESC LIMIT ?;";
        if (sqlite3_prepare_v2(db->sql, q, -1, &st, NULL) == SQLITE_OK) {
            if (camera_id_filter && camera_id_filter[0]) {
                sqlite3_bind_text(st, 1, camera_id_filter, -1, SQLITE_TRANSIENT);
                sqlite3_bind_int(st, 2, max_count);
            } else {
                sqlite3_bind_int(st, 1, max_count);
            }
            while (n < max_count && sqlite3_step(st) == SQLITE_ROW) {
                RecordedClipEntity *cl = &out[n++];
                memset(cl, 0, sizeof(*cl));
                col_str(st, 0, cl->id, sizeof(cl->id));
                col_str(st, 1, cl->camera_id, sizeof(cl->camera_id));
                col_str(st, 2, cl->camera_name, sizeof(cl->camera_name));
                cl->timestamp_ms = sqlite3_column_int64(st, 3);
                cl->duration_seconds = sqlite3_column_int(st, 4);
                cl->file_size_mb = (float)sqlite3_column_double(st, 5);
                cl->trigger_type = (ClipTriggerType)sqlite3_column_int(st, 6);
                cl->motion_score = sqlite3_column_int(st, 7);
                col_str(st, 8, cl->file_path, sizeof(cl->file_path));
                col_str(st, 9, cl->local_export_uri, sizeof(cl->local_export_uri));
                cl->cloud_sync_status = (CloudSyncStatus)sqlite3_column_int(st, 10);
                col_str(st, 11, cl->cloud_storage_url, sizeof(cl->cloud_storage_url));
                col_str(st, 12, cl->cloud_provider, sizeof(cl->cloud_provider));
            }
            sqlite3_finalize(st);
        }
        omni_mutex_unlock(&db->lock);
        return n;
    }
#endif
    for (int i = db->clip_count - 1; i >= 0 && n < max_count; i--) {
        if (camera_id_filter && camera_id_filter[0] &&
            strcmp(db->clips[i].camera_id, camera_id_filter) != 0)
            continue;
        out[n++] = db->clips[i];
    }
    omni_mutex_unlock(&db->lock);
    return n;
}

bool db_get_clip(OmniDatabase *db, const char *id, RecordedClipEntity *out) {
    omni_mutex_lock(&db->lock);
#ifdef OMNI_HAVE_SQLITE3
    if (db->sql) {
        sqlite3_stmt *st = NULL;
        bool found = false;
        if (sqlite3_prepare_v2(db->sql, "SELECT * FROM clips WHERE id=?;", -1, &st, NULL) == SQLITE_OK) {
            sqlite3_bind_text(st, 1, id, -1, SQLITE_TRANSIENT);
            if (sqlite3_step(st) == SQLITE_ROW) {
                found = true;
                if (out) {
                    memset(out, 0, sizeof(*out));
                    col_str(st, 0, out->id, sizeof(out->id));
                    col_str(st, 1, out->camera_id, sizeof(out->camera_id));
                    col_str(st, 2, out->camera_name, sizeof(out->camera_name));
                    out->timestamp_ms = sqlite3_column_int64(st, 3);
                    out->duration_seconds = sqlite3_column_int(st, 4);
                    out->file_size_mb = (float)sqlite3_column_double(st, 5);
                    out->trigger_type = (ClipTriggerType)sqlite3_column_int(st, 6);
                    out->motion_score = sqlite3_column_int(st, 7);
                    col_str(st, 8, out->file_path, sizeof(out->file_path));
                    col_str(st, 9, out->local_export_uri, sizeof(out->local_export_uri));
                    out->cloud_sync_status = (CloudSyncStatus)sqlite3_column_int(st, 10);
                    col_str(st, 11, out->cloud_storage_url, sizeof(out->cloud_storage_url));
                    col_str(st, 12, out->cloud_provider, sizeof(out->cloud_provider));
                }
            }
            sqlite3_finalize(st);
        }
        omni_mutex_unlock(&db->lock);
        return found;
    }
#endif
    for (int i = 0; i < db->clip_count; i++) {
        if (strcmp(db->clips[i].id, id) == 0) {
            if (out) *out = db->clips[i];
            omni_mutex_unlock(&db->lock);
            return true;
        }
    }
    omni_mutex_unlock(&db->lock);
    return false;
}

bool db_upsert_clip(OmniDatabase *db, const RecordedClipEntity *clip) {
    omni_mutex_lock(&db->lock);
#ifdef OMNI_HAVE_SQLITE3
    if (db->sql) {
        sql_upsert_clip(db->sql, clip);
        omni_mutex_unlock(&db->lock);
        return true;
    }
#endif
    for (int i = 0; i < db->clip_count; i++) {
        if (strcmp(db->clips[i].id, clip->id) == 0) {
            db->clips[i] = *clip;
            omni_mutex_unlock(&db->lock);
            return true;
        }
    }
    if (db->clip_count >= OMNI_MAX_CLIPS) {
        memmove(&db->clips[0], &db->clips[1], (OMNI_MAX_CLIPS - 1) * sizeof(RecordedClipEntity));
        db->clip_count = OMNI_MAX_CLIPS - 1;
    }
    db->clips[db->clip_count++] = *clip;
    omni_mutex_unlock(&db->lock);
    return true;
}

bool db_delete_clip(OmniDatabase *db, const char *id) {
    omni_mutex_lock(&db->lock);
#ifdef OMNI_HAVE_SQLITE3
    if (db->sql) {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(db->sql, "DELETE FROM clips WHERE id=?;", -1, &st, NULL) == SQLITE_OK) {
            sqlite3_bind_text(st, 1, id, -1, SQLITE_TRANSIENT);
            sqlite3_step(st);
            sqlite3_finalize(st);
        }
        omni_mutex_unlock(&db->lock);
        return true;
    }
#endif
    for (int i = 0; i < db->clip_count; i++) {
        if (strcmp(db->clips[i].id, id) == 0) {
            memmove(&db->clips[i], &db->clips[i+1],
                    (size_t)(db->clip_count - i - 1) * sizeof(RecordedClipEntity));
            db->clip_count--;
            break;
        }
    }
    omni_mutex_unlock(&db->lock);
    return true;
}

/* ==================== ALERTS ==================== */
int db_get_alerts(OmniDatabase *db, int limit, MotionAlertEntity *out, int max_count) {
    omni_mutex_lock(&db->lock);
    int cap = (limit > 0 && limit < max_count) ? limit : max_count;
    int n = 0;
#ifdef OMNI_HAVE_SQLITE3
    if (db->sql) {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(db->sql, "SELECT * FROM alerts ORDER BY timestamp_ms DESC LIMIT ?;", -1, &st, NULL) == SQLITE_OK) {
            sqlite3_bind_int(st, 1, cap);
            while (n < cap && sqlite3_step(st) == SQLITE_ROW) {
                MotionAlertEntity *a = &out[n++];
                memset(a, 0, sizeof(*a));
                col_str(st, 0, a->id, sizeof(a->id));
                col_str(st, 1, a->camera_id, sizeof(a->camera_id));
                col_str(st, 2, a->camera_name, sizeof(a->camera_name));
                a->timestamp_ms = sqlite3_column_int64(st, 3);
                a->motion_level = sqlite3_column_int(st, 4);
                a->severity = (MotionSeverity)sqlite3_column_int(st, 5);
                col_str(st, 6, a->description, sizeof(a->description));
                a->is_read = sqlite3_column_int(st, 7) != 0;
                col_str(st, 8, a->snapshot_path, sizeof(a->snapshot_path));
                col_str(st, 9, a->recording_clip_id, sizeof(a->recording_clip_id));
            }
            sqlite3_finalize(st);
        }
        omni_mutex_unlock(&db->lock);
        return n;
    }
#endif
    for (int i = db->alert_count - 1; i >= 0 && n < cap; i--) out[n++] = db->alerts[i];
    omni_mutex_unlock(&db->lock);
    return n;
}

bool db_add_alert(OmniDatabase *db, const MotionAlertEntity *alert) {
    omni_mutex_lock(&db->lock);
#ifdef OMNI_HAVE_SQLITE3
    if (db->sql) {
        sql_upsert_alert(db->sql, alert);
        omni_mutex_unlock(&db->lock);
        return true;
    }
#endif
    if (db->alert_count >= OMNI_MAX_ALERTS) {
        memmove(&db->alerts[0], &db->alerts[1], (OMNI_MAX_ALERTS - 1) * sizeof(MotionAlertEntity));
        db->alert_count = OMNI_MAX_ALERTS - 1;
    }
    db->alerts[db->alert_count++] = *alert;
    omni_mutex_unlock(&db->lock);
    return true;
}

bool db_mark_alert_read(OmniDatabase *db, const char *id) {
    omni_mutex_lock(&db->lock);
#ifdef OMNI_HAVE_SQLITE3
    if (db->sql) {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(db->sql, "UPDATE alerts SET is_read=1 WHERE id=?;", -1, &st, NULL) == SQLITE_OK) {
            sqlite3_bind_text(st, 1, id, -1, SQLITE_TRANSIENT);
            sqlite3_step(st);
            sqlite3_finalize(st);
        }
        omni_mutex_unlock(&db->lock);
        return true;
    }
#endif
    for (int i = 0; i < db->alert_count; i++) {
        if (strcmp(db->alerts[i].id, id) == 0) db->alerts[i].is_read = true;
    }
    omni_mutex_unlock(&db->lock);
    return true;
}

void db_mark_all_alerts_read(OmniDatabase *db) {
    omni_mutex_lock(&db->lock);
#ifdef OMNI_HAVE_SQLITE3
    if (db->sql) {
        sqlite3_exec(db->sql, "UPDATE alerts SET is_read=1;", NULL, NULL, NULL);
        omni_mutex_unlock(&db->lock);
        return;
    }
#endif
    for (int i = 0; i < db->alert_count; i++) db->alerts[i].is_read = true;
    omni_mutex_unlock(&db->lock);
}

void db_clear_alerts(OmniDatabase *db) {
    omni_mutex_lock(&db->lock);
#ifdef OMNI_HAVE_SQLITE3
    if (db->sql) {
        sqlite3_exec(db->sql, "DELETE FROM alerts;", NULL, NULL, NULL);
        omni_mutex_unlock(&db->lock);
        return;
    }
#endif
    db->alert_count = 0;
    omni_mutex_unlock(&db->lock);
}

/* ==================== SCHEDULES ==================== */
int db_get_schedules(OmniDatabase *db, RecordingScheduleEntity *out, int max_count) {
    omni_mutex_lock(&db->lock);
    int n = 0;
#ifdef OMNI_HAVE_SQLITE3
    if (db->sql) {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(db->sql, "SELECT * FROM schedules;", -1, &st, NULL) == SQLITE_OK) {
            while (n < max_count && sqlite3_step(st) == SQLITE_ROW) {
                RecordingScheduleEntity *s = &out[n++];
                memset(s, 0, sizeof(*s));
                col_str(st, 0, s->id, sizeof(s->id));
                col_str(st, 1, s->name, sizeof(s->name));
                col_str(st, 2, s->days_of_week, sizeof(s->days_of_week));
                s->start_hour = sqlite3_column_int(st, 3);
                s->start_minute = sqlite3_column_int(st, 4);
                s->end_hour = sqlite3_column_int(st, 5);
                s->end_minute = sqlite3_column_int(st, 6);
                s->mode = (RecordingMode)sqlite3_column_int(st, 7);
                s->is_enabled = sqlite3_column_int(st, 8) != 0;
                col_str(st, 9, s->target_camera_ids, sizeof(s->target_camera_ids));
                s->cloud_backup_on_finish = sqlite3_column_int(st, 10) != 0;
            }
            sqlite3_finalize(st);
        }
        omni_mutex_unlock(&db->lock);
        return n;
    }
#endif
    n = db->schedule_count < max_count ? db->schedule_count : max_count;
    memcpy(out, db->schedules, (size_t)n * sizeof(RecordingScheduleEntity));
    omni_mutex_unlock(&db->lock);
    return n;
}

bool db_upsert_schedule(OmniDatabase *db, const RecordingScheduleEntity *sched) {
    omni_mutex_lock(&db->lock);
#ifdef OMNI_HAVE_SQLITE3
    if (db->sql) {
        sql_upsert_schedule(db->sql, sched);
        omni_mutex_unlock(&db->lock);
        return true;
    }
#endif
    for (int i = 0; i < db->schedule_count; i++) {
        if (strcmp(db->schedules[i].id, sched->id) == 0) {
            db->schedules[i] = *sched;
            omni_mutex_unlock(&db->lock);
            return true;
        }
    }
    if (db->schedule_count < OMNI_MAX_SCHEDULES) db->schedules[db->schedule_count++] = *sched;
    omni_mutex_unlock(&db->lock);
    return true;
}

bool db_delete_schedule(OmniDatabase *db, const char *id) {
    omni_mutex_lock(&db->lock);
#ifdef OMNI_HAVE_SQLITE3
    if (db->sql) {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(db->sql, "DELETE FROM schedules WHERE id=?;", -1, &st, NULL) == SQLITE_OK) {
            sqlite3_bind_text(st, 1, id, -1, SQLITE_TRANSIENT);
            sqlite3_step(st);
            sqlite3_finalize(st);
        }
        omni_mutex_unlock(&db->lock);
        return true;
    }
#endif
    for (int i = 0; i < db->schedule_count; i++) {
        if (strcmp(db->schedules[i].id, id) == 0) {
            memmove(&db->schedules[i], &db->schedules[i+1],
                    (size_t)(db->schedule_count - i - 1) * sizeof(RecordingScheduleEntity));
            db->schedule_count--;
            break;
        }
    }
    omni_mutex_unlock(&db->lock);
    return true;
}

/* ==================== CONFIGS ==================== */
void db_get_cloud_config(OmniDatabase *db, CloudConfigEntity *out) {
    omni_mutex_lock(&db->lock);
    *out = db->cloud;
    omni_mutex_unlock(&db->lock);
}

bool db_set_cloud_config(OmniDatabase *db, const CloudConfigEntity *cfg) {
    omni_mutex_lock(&db->lock);
    db->cloud = *cfg;
#ifdef OMNI_HAVE_SQLITE3
    if (db->sql) sql_save_kv(db->sql, "cloud", &db->cloud, (int)sizeof(db->cloud));
#endif
    omni_mutex_unlock(&db->lock);
    return true;
}

void db_get_hub_config(OmniDatabase *db, RemoteHubConfig *out) {
    omni_mutex_lock(&db->lock);
    *out = db->hub;
    omni_mutex_unlock(&db->lock);
}

bool db_set_hub_config(OmniDatabase *db, const RemoteHubConfig *cfg) {
    omni_mutex_lock(&db->lock);
    db->hub = *cfg;
#ifdef OMNI_HAVE_SQLITE3
    if (db->sql) sql_save_kv(db->sql, "hub", &db->hub, (int)sizeof(db->hub));
#endif
    omni_mutex_unlock(&db->lock);
    return true;
}

void db_get_node_config(OmniDatabase *db, CameraNodeConfig *out) {
    omni_mutex_lock(&db->lock);
    *out = db->node;
    omni_mutex_unlock(&db->lock);
}

bool db_set_node_config(OmniDatabase *db, const CameraNodeConfig *cfg) {
    omni_mutex_lock(&db->lock);
    db->node = *cfg;
#ifdef OMNI_HAVE_SQLITE3
    if (db->sql) sql_save_kv(db->sql, "node", &db->node, (int)sizeof(db->node));
#endif
    omni_mutex_unlock(&db->lock);
    return true;
}

void db_get_dock_config(OmniDatabase *db, DesktopDockConfig *out) {
    omni_mutex_lock(&db->lock);
    if (db->dock.width_px < 140 || db->dock.width_px > 800) {
        db->dock.width_px = 380;
        db->dock.always_on_top = true;
        db->dock.reserve_workarea = true;
    }
    *out = db->dock;
    omni_mutex_unlock(&db->lock);
}

bool db_set_dock_config(OmniDatabase *db, const DesktopDockConfig *cfg) {
    omni_mutex_lock(&db->lock);
    db->dock = *cfg;
    if (db->dock.edge < 0 || db->dock.edge > 3) db->dock.edge = 0;
    if (db->dock.width_px < 140) db->dock.width_px = 140;
    if (db->dock.width_px > 800) db->dock.width_px = 800;
#ifdef OMNI_HAVE_SQLITE3
    if (db->sql) sql_save_kv(db->sql, "dock", &db->dock, (int)sizeof(db->dock));
#endif
    omni_mutex_unlock(&db->lock);
    return true;
}

void db_get_persisted_recordings(OmniDatabase *db, char *out_csv, size_t cap) {
    out_csv[0] = '\0';
    omni_mutex_lock(&db->lock);
#ifdef OMNI_HAVE_SQLITE3
    if (db->sql) {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(db->sql, "SELECT v FROM kv_config WHERE k='manual_recs';", -1, &st, NULL) == SQLITE_OK) {
            if (sqlite3_step(st) == SQLITE_ROW) {
                const unsigned char *txt = sqlite3_column_text(st, 0);
                if (txt) omni_strlcpy(out_csv, (const char *)txt, cap);
            }
            sqlite3_finalize(st);
        }
        omni_mutex_unlock(&db->lock);
        return;
    }
#endif
    omni_strlcpy(out_csv, db->persisted_recs, cap);
    omni_mutex_unlock(&db->lock);
}

void db_set_persisted_recording(OmniDatabase *db, const char *camera_id, bool active) {
    if (!db || !camera_id || !camera_id[0]) return;
    char cur[2048] = {0};
    db_get_persisted_recordings(db, cur, sizeof(cur));

    char next[2048] = {0};
    bool already = false;
    const char *p = cur;
    while (*p) {
        while (*p == ',') p++;
        const char *end = p;
        while (*end && *end != ',') end++;
        size_t len = (size_t)(end - p);
        if (len > 0) {
            bool match = (len == strlen(camera_id) && memcmp(p, camera_id, len) == 0);
            if (match) already = true;
            if (!match || active) {
                if (next[0]) strncat(next, ",", sizeof(next) - strlen(next) - 1);
                strncat(next, p, len < sizeof(next) - strlen(next) - 1 ? len : sizeof(next) - strlen(next) - 1);
            }
        }
        p = (*end == ',') ? (end + 1) : end;
    }
    if (active && !already) {
        if (next[0]) strncat(next, ",", sizeof(next) - strlen(next) - 1);
        strncat(next, camera_id, sizeof(next) - strlen(next) - 1);
    }

    omni_mutex_lock(&db->lock);
    omni_strlcpy(db->persisted_recs, next, sizeof(db->persisted_recs));
#ifdef OMNI_HAVE_SQLITE3
    if (db->sql) {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(db->sql, "INSERT OR REPLACE INTO kv_config(k,v) VALUES('manual_recs',?);", -1, &st, NULL) == SQLITE_OK) {
            sqlite3_bind_text(st, 1, next, -1, SQLITE_TRANSIENT);
            sqlite3_step(st);
            sqlite3_finalize(st);
        }
    }
#endif
    omni_mutex_unlock(&db->lock);
}
