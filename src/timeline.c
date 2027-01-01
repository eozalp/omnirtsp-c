#include "timeline.h"
#include "platform.h"
#include <stdlib.h>
#include <string.h>
#include <time.h>

int64_t timeline_day_start_ms(int64_t timestamp_ms) {
    time_t secs = (time_t)(timestamp_ms / 1000LL);
    struct tm lt;
#ifdef _WIN32
    localtime_s(&lt, &secs);
#else
    localtime_r(&secs, &lt);
#endif
    lt.tm_hour = 0;
    lt.tm_min = 0;
    lt.tm_sec = 0;
    lt.tm_isdst = -1;
    time_t day0 = mktime(&lt);
    return (int64_t)day0 * 1000LL;
}

static int cmp_clips_asc(const void *a, const void *b) {
    const RecordedClipEntity *ca = (const RecordedClipEntity *)a;
    const RecordedClipEntity *cb = (const RecordedClipEntity *)b;
    if (ca->timestamp_ms < cb->timestamp_ms) return -1;
    if (ca->timestamp_ms > cb->timestamp_ms) return 1;
    return 0;
}

void timeline_build(const RecordedClipEntity *clips, int clip_count,
                    const char *camera_id_filter, int64_t day_start_filter_ms,
                    StorageTimeline *out) {
    memset(out, 0, sizeof(*out));
    if (!clips || clip_count <= 0) return;

    int64_t day_end_ms = day_start_filter_ms > 0 ? (day_start_filter_ms + 86400000LL) : 0;
    RecordedClipEntity *sorted = (RecordedClipEntity *)malloc((size_t)clip_count * sizeof(RecordedClipEntity));
    if (!sorted) return;

    int n = 0;
    for (int i = 0; i < clip_count; i++) {
        if (camera_id_filter && camera_id_filter[0] &&
            strcmp(clips[i].camera_id, camera_id_filter) != 0)
            continue;
        if (day_start_filter_ms > 0 &&
            (clips[i].timestamp_ms < day_start_filter_ms || clips[i].timestamp_ms >= day_end_ms))
            continue;
        sorted[n++] = clips[i];
    }

    if (n == 0) { free(sorted); return; }
    qsort(sorted, (size_t)n, sizeof(RecordedClipEntity), cmp_clips_asc);

    out->segments = (TimelineSegment *)calloc((size_t)n, sizeof(TimelineSegment));
    if (!out->segments) { free(sorted); return; }

    int64_t cumulative_ms = 0;
    int64_t prev_end_ms = -1;
    for (int i = 0; i < n; i++) {
        TimelineSegment *seg = &out->segments[i];
        seg->index = i;
        seg->clip = sorted[i];
        seg->duration_ms = (int64_t)(sorted[i].duration_seconds > 0 ? sorted[i].duration_seconds : 1) * 1000LL;
        seg->start_ms = sorted[i].timestamp_ms;
        seg->end_ms = seg->start_ms + seg->duration_ms;
        seg->timeline_start_offset_ms = cumulative_ms;
        if (prev_end_ms >= 0) {
            int64_t raw_gap = seg->start_ms - prev_end_ms;
            seg->gap_before_ms = (raw_gap > TIMELINE_CONTIGUOUS_TOLERANCE_MS) ? raw_gap : 0;
        }
        cumulative_ms += seg->duration_ms;
        prev_end_ms = seg->end_ms;
    }

    out->count = n;
    out->window_start_ms = out->segments[0].start_ms;
    out->window_end_ms = out->segments[n - 1].end_ms;
    out->total_span_ms = out->window_end_ms - out->window_start_ms;
    out->total_footage_ms = cumulative_ms;
    free(sorted);
}

void timeline_free(StorageTimeline *tl) {
    if (!tl) return;
    free(tl->segments);
    memset(tl, 0, sizeof(*tl));
}

bool timeline_resolve_seek_wallclock(const StorageTimeline *tl, int64_t wall_ms,
                                     TimelineSeekTarget *out) {
    if (!tl || tl->count <= 0 || !out) return false;
    if (wall_ms <= tl->segments[0].start_ms) {
        out->segment_index = 0;
        out->position_in_clip_ms = 0;
        return true;
    }
    for (int i = 0; i < tl->count; i++) {
        const TimelineSegment *s = &tl->segments[i];
        if (wall_ms >= s->start_ms && wall_ms <= s->end_ms) {
            out->segment_index = i;
            out->position_in_clip_ms = wall_ms - s->start_ms;
            return true;
        }
        if (wall_ms < s->start_ms) {
            out->segment_index = i;
            out->position_in_clip_ms = 0;
            return true;
        }
    }
    out->segment_index = tl->count - 1;
    out->position_in_clip_ms = tl->segments[tl->count - 1].duration_ms;
    return true;
}

int retention_prune_clips(OmniDatabase *db, const CloudConfigEntity *cfg) {
    if (!db || !cfg) return 0;
    int64_t retention_ms = cloud_config_retention_ms(cfg);
    int64_t now = omni_now_ms();
    int deleted = 0;

    RecordedClipEntity *clips = (RecordedClipEntity *)malloc(OMNI_MAX_CLIPS * sizeof(RecordedClipEntity));
    if (!clips) return 0;
    int n = db_get_clips(db, NULL, clips, OMNI_MAX_CLIPS);
    if (n == 0) { free(clips); return 0; }

    /* Sort oldest first for pruning */
    qsort(clips, (size_t)n, sizeof(RecordedClipEntity), cmp_clips_asc);

    /* 1. Age-based rolling retention */
    if (retention_ms > 0) {
        int64_t cutoff = now - retention_ms;
        for (int i = 0; i < n; i++) {
            if (clips[i].timestamp_ms < cutoff) {
                if (clips[i].file_path[0]) omni_file_delete(clips[i].file_path);
                if (clips[i].local_export_uri[0]) omni_file_delete(clips[i].local_export_uri);
                db_delete_clip(db, clips[i].id);
                clips[i].id[0] = '\0';
                deleted++;
            }
        }
    }

    /* 2. Minimum free space guard */
    if (cfg->min_free_space_mb > 0) {
        HubSystemHealth health;
        omni_get_system_health(db->recordings_dir, now, &health);
        if (health.free_storage_mb > 0 && health.free_storage_mb < cfg->min_free_space_mb) {
            for (int i = 0; i < n; i++) {
                if (!clips[i].id[0]) continue;
                if (clips[i].file_path[0]) omni_file_delete(clips[i].file_path);
                db_delete_clip(db, clips[i].id);
                deleted++;
                omni_get_system_health(db->recordings_dir, now, &health);
                if (health.free_storage_mb >= cfg->min_free_space_mb) break;
            }
        }
    }
    free(clips);
    return deleted;
}
