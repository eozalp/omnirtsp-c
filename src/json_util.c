#include "json_util.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>
#include <ctype.h>

static void jbuf_reserve(JsonBuf *jb, size_t extra) {
    if (jb->len + extra + 1 <= jb->cap) return;
    size_t new_cap = jb->cap ? jb->cap * 2 : 256;
    while (new_cap < jb->len + extra + 1) new_cap *= 2;
    char *p = (char *)realloc(jb->data, new_cap);
    if (!p) return;
    jb->data = p;
    jb->cap = new_cap;
}

void jbuf_init(JsonBuf *jb, size_t initial_cap) {
    jb->len = 0;
    jb->cap = initial_cap > 0 ? initial_cap : 256;
    jb->data = (char *)malloc(jb->cap);
    if (jb->data) jb->data[0] = '\0';
    else jb->cap = 0;
}

void jbuf_free(JsonBuf *jb) {
    free(jb->data);
    jb->data = NULL;
    jb->len = 0;
    jb->cap = 0;
}

void jbuf_append_raw(JsonBuf *jb, const char *s) {
    if (!s) return;
    size_t n = strlen(s);
    jbuf_reserve(jb, n);
    if (!jb->data) return;
    memcpy(jb->data + jb->len, s, n);
    jb->len += n;
    jb->data[jb->len] = '\0';
}

void jbuf_appendf(JsonBuf *jb, const char *fmt, ...) {
    char tmp[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    if ((size_t)n < sizeof(tmp)) {
        jbuf_append_raw(jb, tmp);
    } else {
        char *dyn = (char *)malloc((size_t)n + 1);
        if (!dyn) return;
        va_start(ap, fmt);
        vsnprintf(dyn, (size_t)n + 1, fmt, ap);
        va_end(ap);
        jbuf_append_raw(jb, dyn);
        free(dyn);
    }
}

void jbuf_append_str(JsonBuf *jb, const char *s) {
    jbuf_append_raw(jb, "\"");
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
            switch (*p) {
                case '\"': jbuf_append_raw(jb, "\\\""); break;
                case '\\': jbuf_append_raw(jb, "\\\\"); break;
                case '\b': jbuf_append_raw(jb, "\\b"); break;
                case '\f': jbuf_append_raw(jb, "\\f"); break;
                case '\n': jbuf_append_raw(jb, "\\n"); break;
                case '\r': jbuf_append_raw(jb, "\\r"); break;
                case '\t': jbuf_append_raw(jb, "\\t"); break;
                default:
                    if (*p < 0x20) {
                        jbuf_appendf(jb, "\\u%04x", *p);
                    } else {
                        char c[2] = { (char)*p, '\0' };
                        jbuf_append_raw(jb, c);
                    }
                    break;
            }
        }
    }
    jbuf_append_raw(jb, "\"");
}

void jbuf_kv_str(JsonBuf *jb, const char *key, const char *val, bool comma) {
    jbuf_append_str(jb, key);
    jbuf_append_raw(jb, ":");
    jbuf_append_str(jb, val ? val : "");
    if (comma) jbuf_append_raw(jb, ",");
}

void jbuf_kv_int(JsonBuf *jb, const char *key, int64_t val, bool comma) {
    jbuf_append_str(jb, key);
    jbuf_appendf(jb, ":%lld%s", (long long)val, comma ? "," : "");
}

void jbuf_kv_double(JsonBuf *jb, const char *key, double val, bool comma) {
    jbuf_append_str(jb, key);
    jbuf_appendf(jb, ":%.4f%s", val, comma ? "," : "");
}

void jbuf_kv_bool(JsonBuf *jb, const char *key, bool val, bool comma) {
    jbuf_append_str(jb, key);
    jbuf_appendf(jb, ":%s%s", val ? "true" : "false", comma ? "," : "");
}

/* Find value start pointer for key at depth 0/1 inside json */
static const char *find_json_value(const char *json, const char *key) {
    if (!json || !key) return NULL;
    char pat[160];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    size_t plen = strlen(pat);

    const char *p = json;
    int depth = 0;
    bool in_str = false;
    while (*p) {
        if (*p == '\"') {
            if (!in_str && depth <= 1 && strncmp(p, pat, plen) == 0) {
                const char *after = p + plen;
                while (*after && isspace((unsigned char)*after)) after++;
                if (*after == ':') {
                    after++;
                    while (*after && isspace((unsigned char)*after)) after++;
                    return after;
                }
            }
            in_str = !in_str;
            p++;
            continue;
        }
        if (in_str) {
            if (*p == '\\' && p[1]) p += 2;
            else p++;
            continue;
        }
        if (*p == '{' || *p == '[') depth++;
        else if (*p == '}' || *p == ']') depth--;
        p++;
    }
    return NULL;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool json_get_string(const char *json, const char *key, char *out, size_t out_cap) {
    if (!out || out_cap == 0) return false;
    const char *v = find_json_value(json, key);
    if (!v || *v != '\"') return false;
    v++;
    size_t pos = 0;
    while (*v && *v != '\"') {
        char ch = *v++;
        if (ch == '\\' && *v) {
            char esc = *v++;
            if (esc == 'u' && v[0] && v[1] && v[2] && v[3]) {
                int h0 = hex_nibble(v[0]), h1 = hex_nibble(v[1]),
                    h2 = hex_nibble(v[2]), h3 = hex_nibble(v[3]);
                if (h0 >= 0 && h1 >= 0 && h2 >= 0 && h3 >= 0) {
                    uint32_t cp = (uint32_t)((h0 << 12) | (h1 << 8) | (h2 << 4) | h3);
                    v += 4;
                    if (cp < 0x80) {
                        if (pos + 1 < out_cap) out[pos++] = (char)cp;
                    } else if (cp < 0x800) {
                        if (pos + 2 < out_cap) {
                            out[pos++] = (char)(0xC0 | (cp >> 6));
                            out[pos++] = (char)(0x80 | (cp & 0x3F));
                        }
                    } else {
                        if (pos + 3 < out_cap) {
                            out[pos++] = (char)(0xE0 | (cp >> 12));
                            out[pos++] = (char)(0x80 | ((cp >> 6) & 0x3F));
                            out[pos++] = (char)(0x80 | (cp & 0x3F));
                        }
                    }
                    continue;
                }
            }
            switch (esc) {
                case '\"': ch = '\"'; break;
                case '\\': ch = '\\'; break;
                case '/':  ch = '/';  break;
                case 'b':  ch = '\b'; break;
                case 'f':  ch = '\f'; break;
                case 'n':  ch = '\n'; break;
                case 'r':  ch = '\r'; break;
                case 't':  ch = '\t'; break;
                default:   ch = esc;  break;
            }
        }
        if (pos + 1 < out_cap) out[pos++] = ch;
    }
    out[pos] = '\0';
    return true;
}

bool json_get_int64(const char *json, const char *key, int64_t *out) {
    const char *v = find_json_value(json, key);
    if (!v) return false;
    if (*v == '\"') v++;
    char *end = NULL;
    long long val = strtoll(v, &end, 10);
    if (end == v) return false;
    *out = (int64_t)val;
    return true;
}

bool json_get_int(const char *json, const char *key, int *out) {
    int64_t tmp = 0;
    if (!json_get_int64(json, key, &tmp)) return false;
    *out = (int)tmp;
    return true;
}

bool json_get_double(const char *json, const char *key, double *out) {
    const char *v = find_json_value(json, key);
    if (!v) return false;
    if (*v == '\"') v++;
    char *end = NULL;
    double val = strtod(v, &end);
    if (end == v) return false;
    *out = val;
    return true;
}

bool json_get_bool(const char *json, const char *key, bool *out) {
    const char *v = find_json_value(json, key);
    if (!v) return false;
    if (strncmp(v, "true", 4) == 0) { *out = true; return true; }
    if (strncmp(v, "false", 5) == 0) { *out = false; return true; }
    if (*v == '1') { *out = true; return true; }
    if (*v == '0') { *out = false; return true; }
    return false;
}

char *json_extract_object(const char *json, const char *key) {
    const char *v = find_json_value(json, key);
    if (!v || *v != '{') return NULL;
    const char *p = v;
    int depth = 0;
    bool in_str = false;
    while (*p) {
        if (*p == '\"') {
            in_str = !in_str;
            p++;
            continue;
        }
        if (in_str) {
            if (*p == '\\' && p[1]) p += 2;
            else p++;
            continue;
        }
        if (*p == '{') depth++;
        else if (*p == '}') {
            depth--;
            if (depth == 0) {
                size_t len = (size_t)(p - v + 1);
                char *copy = (char *)malloc(len + 1);
                if (!copy) return NULL;
                memcpy(copy, v, len);
                copy[len] = '\0';
                return copy;
            }
        }
        p++;
    }
    return NULL;
}

int json_foreach_array_object(const char *json, const char *array_key,
                              json_obj_cb cb, void *user_data) {
    const char *v = find_json_value(json, array_key);
    if (!v || *v != '[') return 0;
    const char *p = v + 1;
    int count = 0;
    while (*p) {
        while (*p && (isspace((unsigned char)*p) || *p == ',')) p++;
        if (*p == ']' || *p == '\0') break;
        if (*p != '{') { p++; continue; }
        const char *start = p;
        int depth = 0;
        bool in_str = false;
        while (*p) {
            if (*p == '\"') { in_str = !in_str; p++; continue; }
            if (in_str) {
                if (*p == '\\' && p[1]) p += 2;
                else p++;
                continue;
            }
            if (*p == '{') depth++;
            else if (*p == '}') {
                depth--;
                if (depth == 0) {
                    size_t len = (size_t)(p - start + 1);
                    char *slice = (char *)malloc(len + 1);
                    if (slice) {
                        memcpy(slice, start, len);
                        slice[len] = '\0';
                        cb(slice, user_data);
                        free(slice);
                        count++;
                    }
                    p++;
                    break;
                }
            }
            p++;
        }
    }
    return count;
}
