#ifndef OMNI_DESKTOP_DOCK_H
#define OMNI_DESKTOP_DOCK_H

#include "omnirtsp.h"
#include "db.h"
#include "platform.h"

typedef struct {
    OmniDatabase *db;
    int hub_port;
    volatile bool running;
    DesktopDockConfig cfg;
    omni_mutex_t lock;
#ifdef _WIN32
    omni_thread_t thread;
    bool thread_started;
    void *hwnd;
    void *browser_hwnd;
    omni_thread_t tray_thread;
    bool tray_started;
    void *tray_hwnd;
    volatile bool *shutdown_flag;
#else
    int child_pid;
#endif
} DesktopDock;

void desktop_dock_init(DesktopDock *dock, OmniDatabase *db, int hub_port);
void desktop_tray_start(DesktopDock *dock, volatile bool *shutdown_flag);
void desktop_tray_stop(DesktopDock *dock);
bool desktop_dock_is_supported(void);
const char *desktop_dock_platform_note(void);
bool desktop_dock_start(DesktopDock *dock, const DesktopDockConfig *cfg);
void desktop_dock_update(DesktopDock *dock, const DesktopDockConfig *cfg);
void desktop_dock_stop(DesktopDock *dock);
bool desktop_dock_is_running(DesktopDock *dock);
void desktop_dock_destroy(DesktopDock *dock);

#endif /* OMNI_DESKTOP_DOCK_H */
