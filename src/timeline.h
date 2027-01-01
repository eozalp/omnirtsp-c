#ifndef OMNI_TIMELINE_H
#define OMNI_TIMELINE_H

#include "omnirtsp.h"
#include "db.h"

#define TIMELINE_CONTIGUOUS_TOLERANCE_MS 5000LL

typedef struct {
    int index;
    RecordedClipEntity clip;
    int64_t start_ms;
    int64_t end_ms;
    int64_t duration_ms;
    int64_t timeline_start_offset_ms;
    int64_t gap_before_ms;
} TimelineSegment;

typedef struct {
    TimelineSegment *segments;
    int count;
    int64_t window_start_ms;
    int64_t window_end_ms;
    int64_t total_span_ms;
    int64_t total_footage_ms;
} StorageTimeline;

typedef struct {
    int segment_index;
    int64_t position_in_clip_ms;
} TimelineSeekTarget;

int64_t timeline_day_start_ms(int64_t timestamp_ms);
void timeline_build(const RecordedClipEntity *clips, int clip_count,
                    const char *camera_id_filter, int64_t day_start_filter_ms,
                    StorageTimeline *out);
void timeline_free(StorageTimeline *tl);
bool timeline_resolve_seek_wallclock(const StorageTimeline *tl, int64_t wall_ms,
                                     TimelineSeekTarget *out);

/* StorageRetentionEngine: prune expired clips & enforce min_free_space_mb */
int retention_prune_clips(OmniDatabase *db, const CloudConfigEntity *cfg);

#endif /* OMNI_TIMELINE_H */
