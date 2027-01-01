#ifndef OMNI_JSON_UTIL_H
#define OMNI_JSON_UTIL_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} JsonBuf;

void jbuf_init(JsonBuf *jb, size_t initial_cap);
void jbuf_free(JsonBuf *jb);
void jbuf_append_raw(JsonBuf *jb, const char *s);
#if defined(__GNUC__) || defined(__clang__)
void jbuf_appendf(JsonBuf *jb, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
#else
void jbuf_appendf(JsonBuf *jb, const char *fmt, ...);
#endif
void jbuf_append_str(JsonBuf *jb, const char *s); /* emits quoted & escaped JSON string */
void jbuf_kv_str(JsonBuf *jb, const char *key, const char *val, bool comma);
void jbuf_kv_int(JsonBuf *jb, const char *key, int64_t val, bool comma);
void jbuf_kv_double(JsonBuf *jb, const char *key, double val, bool comma);
void jbuf_kv_bool(JsonBuf *jb, const char *key, bool val, bool comma);

/* Lightweight JSON object field extractors (works on flat or bounded object slices) */
bool json_get_string(const char *json, const char *key, char *out, size_t out_cap);
bool json_get_int(const char *json, const char *key, int *out);
bool json_get_int64(const char *json, const char *key, int64_t *out);
bool json_get_double(const char *json, const char *key, double *out);
bool json_get_bool(const char *json, const char *key, bool *out);

/* Iterate over object elements inside a JSON array field (e.g. "cameras": [ {...}, {...} ]) */
typedef void (*json_obj_cb)(const char *obj_json, void *user_data);
int json_foreach_array_object(const char *json, const char *array_key,
                              json_obj_cb cb, void *user_data);

/* Extract a nested JSON object slice for a given key (caller frees returned string) */
char *json_extract_object(const char *json, const char *key);

#endif /* OMNI_JSON_UTIL_H */
