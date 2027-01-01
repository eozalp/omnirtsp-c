#ifndef OMNI_CRYPTO_H
#define OMNI_CRYPTO_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/* SHA-256 */
void omni_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
void omni_sha256_hex(const uint8_t *data, size_t len, char out_hex[65]);

/* HMAC-SHA256 */
void omni_hmac_sha256(const uint8_t *key, size_t key_len,
                      const uint8_t *msg, size_t msg_len,
                      uint8_t out[32]);

/* PBKDF2-HMAC-SHA256 */
void omni_pbkdf2_hmac_sha256(const uint8_t *password, size_t pass_len,
                             const uint8_t *salt, size_t salt_len,
                             int iterations,
                             uint8_t *out, size_t out_len);

/* SHA-1 (for ONVIF WS-Security PasswordDigest) */
void omni_sha1(const uint8_t *data, size_t len, uint8_t out[20]);

/* MD5 (for RTSP / ONVIF HTTP Digest auth) */
void omni_md5(const uint8_t *data, size_t len, uint8_t out[16]);
void omni_md5_hex(const uint8_t *data, size_t len, char out_hex[33]);

/* Hex & Base64 */
void omni_hex_encode(const uint8_t *in, size_t len, char *out);
size_t omni_hex_decode(const char *hex, uint8_t *out, size_t max_out);
size_t omni_base64_encode(const uint8_t *in, size_t len, char *out, size_t out_cap);
size_t omni_base64_decode(const char *in, uint8_t *out, size_t out_cap);

/* Random & Constant-Time Compare */
void omni_random_bytes(uint8_t *out, size_t len);
void omni_random_hex(char *out, size_t num_bytes);
void omni_uuid_v4(char out[37]);
bool omni_ct_equal(const void *a, const void *b, size_t len);

#endif /* OMNI_CRYPTO_H */
