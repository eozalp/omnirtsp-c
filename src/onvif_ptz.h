#ifndef OMNI_ONVIF_PTZ_H
#define OMNI_ONVIF_PTZ_H

#include "omnirtsp.h"

/* Build ONVIF SOAP 1.2 envelope with optional WS-Security PasswordDigest */
void onvif_build_soap_envelope(const char *username, const char *password,
                               const char *body_xml, char *out, size_t out_cap);

/* Build PTZ SOAP action bodies */
void onvif_build_continuous_move_body(const char *profile_token, float pan, float tilt, float zoom,
                                      char *out, size_t out_cap);
void onvif_build_relative_move_body(const char *profile_token, float pan, float tilt, float zoom,
                                    char *out, size_t out_cap);
void onvif_build_stop_body(const char *profile_token, char *out, size_t out_cap);

/* Execute ONVIF PTZ action on camera */
bool onvif_perform_ptz(const CameraEntity *cam, const char *action,
                       float pan, float tilt, float zoom, const char *preset_token,
                       char *out_msg, size_t msg_cap);

/* Fetch first profile token & RTSP StreamUri via ONVIF Media service */
bool onvif_get_stream_uri(const CameraEntity *cam, char *out_uri, size_t uri_cap,
                          char *out_profile, size_t prof_cap);

/* Fetch PTZ presets */
int onvif_get_presets(const CameraEntity *cam, OnvifPreset *out_list, int max_count);

#endif /* OMNI_ONVIF_PTZ_H */
