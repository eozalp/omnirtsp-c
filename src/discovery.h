#ifndef OMNI_DISCOVERY_H
#define OMNI_DISCOVERY_H

#include "omnirtsp.h"
#include "db.h"

/* Build ONVIF WS-Discovery SOAP Probe XML */
void discovery_build_ws_probe_xml(const char *uuid, char *out, size_t out_cap);

/* Parse WS-Discovery ProbeMatches XML response */
bool discovery_parse_ws_response(const char *xml, const char *sender_ip, DiscoveredCamera *out);

/* Detect camera brand & default RTSP path from banner/scopes */
void discovery_detect_brand(const char *text, char *out_brand, size_t brand_cap,
                            char *out_rtsp_path, size_t path_cap);

/* Full dual-wave WS-Discovery + LAN subnet port scan */
int discovery_scan_network(OmniDatabase *db, DiscoveredCamera *out_list, int max_count);

#endif /* OMNI_DISCOVERY_H */
