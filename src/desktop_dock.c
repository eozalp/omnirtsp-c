#include "desktop_dock.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#include <shellapi.h>

#define WM_DOCK_CALLBACK (WM_APP + 101)
#define WM_DOCK_UPDATE   (WM_APP + 102)
#define WM_DOCK_CLOSE    (WM_APP + 103)
#define DOCK_TIMER_ID    1
#define DOCK_HDR_H       34
#define DOCK_GRIP_W      6

typedef struct {
    DesktopDock *dock;
    HWND hwnd;
    HWND browser_hwnd;
    bool appbar_registered;
    bool dragging;
    int drag_start_x;
    int drag_start_w;
    RECT last_content_rc;
    RECT btn_left;
    RECT btn_right;
    RECT btn_minus;
    RECT btn_plus;
    RECT btn_close;
} WinDockState;

static void find_sidebar_browser_cb_helper(HWND h, LPARAM lp) {
    HWND *out = (HWND *)lp;
    if (*out) return;
    if (!IsWindowVisible(h)) return;
    char title[256] = {0};
    GetWindowTextA(h, title, sizeof(title));
    if (strstr(title, "OmniView Sidebar") != NULL) {
        *out = h;
    }
}

static BOOL CALLBACK enum_browser_proc(HWND h, LPARAM lp) {
    find_sidebar_browser_cb_helper(h, lp);
    return (*(HWND *)lp == NULL) ? TRUE : FALSE;
}

static void launch_win_browser_sidebar(DesktopDock *dock, RECT content_rc) {
    char url[256], prof[700], args[1200];
    snprintf(url, sizeof(url), "http://127.0.0.1:%d/?mode=sidebar", dock->hub_port);
    snprintf(prof, sizeof(prof), "%s\\sidebar_profile", dock->db ? dock->db->data_dir : ".");
    omni_mkdir_p(prof);

    int w = content_rc.right - content_rc.left;
    int h = content_rc.bottom - content_rc.top;
    if (w < 200) w = 380;
    if (h < 200) h = 800;

    snprintf(args, sizeof(args),
             "--app=%s --user-data-dir=\"%s\" --window-position=%ld,%ld --window-size=%d,%d --disable-features=msEdgeSidebarV2",
             url, prof, (long)content_rc.left, (long)content_rc.top, w, h);

    const char *candidates[] = {
        "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
        "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
        "msedge.exe",
        "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
        "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
        "chrome.exe"
    };
    for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
        HINSTANCE r = ShellExecuteA(NULL, "open", candidates[i], args, NULL, SW_SHOWNORMAL);
        if ((intptr_t)r > 32) return;
    }
    /* Fallback: default system browser */
    ShellExecuteA(NULL, "open", url, NULL, NULL, SW_SHOWNORMAL);
}

static void win_dock_position_browser(WinDockState *st) {
    if (!st->browser_hwnd || !IsWindow(st->browser_hwnd)) {
        HWND found = NULL;
        EnumWindows(enum_browser_proc, (LPARAM)&found);
        if (found && found != st->hwnd) {
            st->browser_hwnd = found;
            st->dock->browser_hwnd = (void *)found;
            /* Strip window chrome so it sits seamlessly inside the AppBar */
            LONG style = GetWindowLongA(found, GWL_STYLE);
            style &= ~(WS_CAPTION | WS_THICKFRAME | WS_MINIMIZEBOX | WS_MAXIMIZEBOX);
            style |= WS_POPUP;
            SetWindowLongA(found, GWL_STYLE, style);
            LONG ex = GetWindowLongA(found, GWL_EXSTYLE);
            ex |= WS_EX_TOOLWINDOW;
            SetWindowLongA(found, GWL_EXSTYLE, ex);
        }
    }
    if (!st->browser_hwnd || !IsWindow(st->browser_hwnd)) return;

    RECT wr;
    GetWindowRect(st->hwnd, &wr);
    int left = wr.left + (st->dock->cfg.edge == 0 ? DOCK_GRIP_W : 0);
    int right = wr.right - (st->dock->cfg.edge == 1 ? DOCK_GRIP_W : 0);
    int top = wr.top + DOCK_HDR_H;
    int bottom = wr.bottom;
    int w = right - left;
    int h = bottom - top;
    if (w < 100 || h < 100) return;

    HWND insert_after = st->dock->cfg.always_on_top ? HWND_TOPMOST : HWND_TOP;
    SetWindowPos(st->browser_hwnd, insert_after, left, top, w, h,
                 SWP_NOACTIVATE | SWP_SHOWWINDOW | SWP_FRAMECHANGED);
}

static void win_dock_apply_layout(WinDockState *st) {
    DesktopDockConfig cfg;
    omni_mutex_lock(&st->dock->lock);
    cfg = st->dock->cfg;
    omni_mutex_unlock(&st->dock->lock);

    if (cfg.width_px < 260) cfg.width_px = 260;
    if (cfg.width_px > 800) cfg.width_px = 800;

    HMONITOR mon = MonitorFromWindow(st->hwnd, MONITOR_DEFAULTTOPRIMARY);
    MONITORINFO mi;
    memset(&mi, 0, sizeof(mi));
    mi.cbSize = sizeof(mi);
    GetMonitorInfoA(mon, &mi);
    RECT mon_rc = mi.rcMonitor;

    RECT target = mon_rc;
    if (cfg.edge == 1) { /* LEFT */
        target.left = mon_rc.left;
        target.right = mon_rc.left + cfg.width_px;
    } else { /* RIGHT */
        target.right = mon_rc.right;
        target.left = mon_rc.right - cfg.width_px;
    }

    if (cfg.reserve_workarea) {
        APPBARDATA abd;
        memset(&abd, 0, sizeof(abd));
        abd.cbSize = sizeof(abd);
        abd.hWnd = st->hwnd;
        abd.uCallbackMessage = WM_DOCK_CALLBACK;
        if (!st->appbar_registered) {
            SHAppBarMessage(ABM_NEW, &abd);
            st->appbar_registered = true;
        }
        abd.uEdge = (cfg.edge == 1) ? ABE_LEFT : ABE_RIGHT;
        abd.rc = target;
        SHAppBarMessage(ABM_QUERYPOS, &abd);
        if (abd.uEdge == ABE_LEFT) abd.rc.right = abd.rc.left + cfg.width_px;
        else abd.rc.left = abd.rc.right - cfg.width_px;
        SHAppBarMessage(ABM_SETPOS, &abd);
        target = abd.rc;
    } else if (st->appbar_registered) {
        APPBARDATA abd;
        memset(&abd, 0, sizeof(abd));
        abd.cbSize = sizeof(abd);
        abd.hWnd = st->hwnd;
        SHAppBarMessage(ABM_REMOVE, &abd);
        st->appbar_registered = false;
    }

    HWND z = cfg.always_on_top ? HWND_TOPMOST : HWND_NOTOPMOST;
    SetWindowPos(st->hwnd, z, target.left, target.top,
                 target.right - target.left, target.bottom - target.top,
                 SWP_NOACTIVATE | SWP_SHOWWINDOW);
    InvalidateRect(st->hwnd, NULL, TRUE);
    win_dock_position_browser(st);
}

static void win_dock_save_cfg(WinDockState *st) {
    if (st->dock->db) {
        DesktopDockConfig c;
        omni_mutex_lock(&st->dock->lock);
        c = st->dock->cfg;
        omni_mutex_unlock(&st->dock->lock);
        db_set_dock_config(st->dock->db, &c);
    }
}

static bool point_in_grip(WinDockState *st, int x) {
    RECT cr;
    GetClientRect(st->hwnd, &cr);
    if (st->dock->cfg.edge == 0) return x >= 0 && x <= DOCK_GRIP_W + 2;
    return x >= (cr.right - DOCK_GRIP_W - 2) && x <= cr.right;
}

static LRESULT CALLBACK win_dock_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    WinDockState *st = (WinDockState *)GetWindowLongPtrA(hwnd, GWLP_USERDATA);

    if (msg == WM_NCCREATE) {
        CREATESTRUCTA *cs = (CREATESTRUCTA *)lp;
        st = (WinDockState *)cs->lpCreateParams;
        st->hwnd = hwnd;
        SetWindowLongPtrA(hwnd, GWLP_USERDATA, (LONG_PTR)st);
        return TRUE;
    }
    if (!st) return DefWindowProcA(hwnd, msg, wp, lp);

    switch (msg) {
    case WM_DOCK_CALLBACK:
        if (wp == ABN_POSCHANGED) {
            win_dock_apply_layout(st);
        } else if (wp == ABN_FULLSCREENAPP) {
            bool fs = (lp != 0);
            HWND z = (!fs && st->dock->cfg.always_on_top) ? HWND_TOPMOST : HWND_BOTTOM;
            SetWindowPos(hwnd, z, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
            if (st->browser_hwnd && IsWindow(st->browser_hwnd)) {
                SetWindowPos(st->browser_hwnd, z, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
            }
        }
        return 0;

    case WM_DOCK_UPDATE:
        win_dock_apply_layout(st);
        return 0;

    case WM_DOCK_CLOSE:
        DestroyWindow(hwnd);
        return 0;

    case WM_TIMER:
        if (wp == DOCK_TIMER_ID) {
            win_dock_position_browser(st);
        }
        return 0;

    case WM_SETCURSOR: {
        POINT pt; GetCursorPos(&pt); ScreenToClient(hwnd, &pt);
        if (point_in_grip(st, pt.x)) {
            SetCursor(LoadCursorA(NULL, IDC_SIZEWE));
            return TRUE;
        }
        break;
    }

    case WM_LBUTTONDOWN: {
        int x = (short)LOWORD(lp);
        int y = (short)HIWORD(lp);
        POINT pt = { x, y };
        if (point_in_grip(st, x)) {
            st->dragging = true;
            POINT spt; GetCursorPos(&spt);
            st->drag_start_x = spt.x;
            st->drag_start_w = st->dock->cfg.width_px;
            SetCapture(hwnd);
            return 0;
        }
        if (PtInRect(&st->btn_left, pt)) {
            st->dock->cfg.edge = 1; win_dock_apply_layout(st); win_dock_save_cfg(st); return 0;
        }
        if (PtInRect(&st->btn_right, pt)) {
            st->dock->cfg.edge = 0; win_dock_apply_layout(st); win_dock_save_cfg(st); return 0;
        }
        if (PtInRect(&st->btn_minus, pt)) {
            st->dock->cfg.width_px -= 40;
            if (st->dock->cfg.width_px < 260) st->dock->cfg.width_px = 260;
            win_dock_apply_layout(st); win_dock_save_cfg(st); return 0;
        }
        if (PtInRect(&st->btn_plus, pt)) {
            st->dock->cfg.width_px += 40;
            if (st->dock->cfg.width_px > 800) st->dock->cfg.width_px = 800;
            win_dock_apply_layout(st); win_dock_save_cfg(st); return 0;
        }
        if (PtInRect(&st->btn_close, pt)) {
            st->dock->cfg.enabled = false;
            win_dock_save_cfg(st);
            DestroyWindow(hwnd);
            return 0;
        }
        return 0;
    }

    case WM_MOUSEMOVE:
        if (st->dragging) {
            POINT spt; GetCursorPos(&spt);
            int dx = spt.x - st->drag_start_x;
            int nw = (st->dock->cfg.edge == 0) ? (st->drag_start_w - dx) : (st->drag_start_w + dx);
            if (nw < 260) nw = 260;
            if (nw > 800) nw = 800;
            if (nw != st->dock->cfg.width_px) {
                st->dock->cfg.width_px = nw;
                win_dock_apply_layout(st);
            }
            return 0;
        }
        break;

    case WM_LBUTTONUP:
        if (st->dragging) {
            st->dragging = false;
            ReleaseCapture();
            win_dock_save_cfg(st);
            return 0;
        }
        break;

    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hwnd, &ps);
        RECT cr; GetClientRect(hwnd, &cr);

        HBRUSH bg = CreateSolidBrush(RGB(11, 18, 32));
        FillRect(hdc, &cr, bg);
        DeleteObject(bg);

        /* Inner resize grip strip */
        RECT grip = cr;
        if (st->dock->cfg.edge == 0) grip.right = DOCK_GRIP_W;
        else grip.left = cr.right - DOCK_GRIP_W;
        HBRUSH gbr = CreateSolidBrush(RGB(34, 211, 238));
        FillRect(hdc, &grip, gbr);
        DeleteObject(gbr);

        /* Header bar */
        RECT hdr = { cr.left + (st->dock->cfg.edge == 0 ? DOCK_GRIP_W : 0), 0,
                     cr.right - (st->dock->cfg.edge == 1 ? DOCK_GRIP_W : 0), DOCK_HDR_H };
        HBRUSH hbr = CreateSolidBrush(RGB(17, 26, 46));
        FillRect(hdc, &hdr, hbr);
        DeleteObject(hbr);

        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, RGB(241, 245, 249));
        RECT tr = { hdr.left + 10, 6, hdr.right - 145, DOCK_HDR_H - 4 };
        DrawTextA(hdc, "OmniView Dock", -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        int bx = hdr.right - 138;
        int by = 5, bw = 24, bh = 24, gap = 3;
        SetRect(&st->btn_left,  bx, by, bx + bw, by + bh); bx += bw + gap;
        SetRect(&st->btn_right, bx, by, bx + bw, by + bh); bx += bw + gap;
        SetRect(&st->btn_minus, bx, by, bx + bw, by + bh); bx += bw + gap;
        SetRect(&st->btn_plus,  bx, by, bx + bw, by + bh); bx += bw + gap;
        SetRect(&st->btn_close, bx, by, bx + bw, by + bh);

        const RECT *btns[5] = { &st->btn_left, &st->btn_right, &st->btn_minus, &st->btn_plus, &st->btn_close };
        const char *lbls[5] = { "L", "R", "-", "+", "X" };
        for (int i = 0; i < 5; i++) {
            bool active = (i == 0 && st->dock->cfg.edge == 1) || (i == 1 && st->dock->cfg.edge == 0);
            HBRUSH b = CreateSolidBrush(i == 4 ? RGB(127, 29, 29) : (active ? RGB(14, 116, 144) : RGB(30, 41, 59)));
            FillRect(hdc, btns[i], b);
            DeleteObject(b);
            RECT r2 = *btns[i];
            DrawTextA(hdc, lbls[i], -1, &r2, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        }

        EndPaint(hwnd, &ps);
        return 0;
    }

    case WM_DESTROY:
        KillTimer(hwnd, DOCK_TIMER_ID);
        if (st->browser_hwnd && IsWindow(st->browser_hwnd)) {
            PostMessageA(st->browser_hwnd, WM_CLOSE, 0, 0);
        }
        if (st->appbar_registered) {
            APPBARDATA abd;
            memset(&abd, 0, sizeof(abd));
            abd.cbSize = sizeof(abd);
            abd.hWnd = hwnd;
            SHAppBarMessage(ABM_REMOVE, &abd);
            st->appbar_registered = false;
        }
        st->dock->hwnd = NULL;
        st->dock->browser_hwnd = NULL;
        st->dock->running = false;
        PostQuitMessage(0);
        return 0;
    }

    return DefWindowProcA(hwnd, msg, wp, lp);
}

static void *win_dock_thread(void *arg) {
    DesktopDock *dock = (DesktopDock *)arg;
    WinDockState st;
    memset(&st, 0, sizeof(st));
    st.dock = dock;

    WNDCLASSA wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = win_dock_wndproc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "OmniViewDesktopAppBar";
    wc.hCursor = LoadCursorA(NULL, IDC_ARROW);
    RegisterClassA(&wc);

    HWND hwnd = CreateWindowExA(
        WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
        wc.lpszClassName, "OmniView Desktop Dock",
        WS_POPUP | WS_CLIPCHILDREN,
        0, 0, dock->cfg.width_px, 800,
        NULL, NULL, wc.hInstance, &st);
    if (!hwnd) {
        dock->running = false;
        return NULL;
    }

    dock->hwnd = (void *)hwnd;
    win_dock_apply_layout(&st);

    RECT wr; GetWindowRect(hwnd, &wr);
    wr.top += DOCK_HDR_H;
    launch_win_browser_sidebar(dock, wr);
    SetTimer(hwnd, DOCK_TIMER_ID, 180, NULL);

    MSG m;
    while (GetMessageA(&m, NULL, 0, 0) > 0) {
        TranslateMessage(&m);
        DispatchMessageA(&m);
    }
    return NULL;
}
#elif defined(__linux__) && !defined(__ANDROID__)
#include <unistd.h>
#include <signal.h>
#include <sys/wait.h>
#endif

void desktop_dock_init(DesktopDock *dock, OmniDatabase *db, int hub_port) {
    memset(dock, 0, sizeof(*dock));
    dock->db = db;
    dock->hub_port = hub_port > 0 ? hub_port : 8088;
    omni_mutex_init(&dock->lock);
    if (db) db_get_dock_config(db, &dock->cfg);
    else {
        dock->cfg.edge = 0;
        dock->cfg.width_px = 380;
        dock->cfg.always_on_top = true;
        dock->cfg.reserve_workarea = true;
    }
}

bool desktop_dock_is_supported(void) {
#if defined(_WIN32)
    return true;
#elif defined(__linux__) && !defined(__ANDROID__)
    return getenv("DISPLAY") != NULL;
#else
    return false;
#endif
}

const char *desktop_dock_platform_note(void) {
#if defined(_WIN32)
    return "Windows AppBar active: reserves screen edge, pushes all other windows aside, and supports live drag-resize.";
#elif defined(__linux__) && !defined(__ANDROID__)
    return "Linux X11 Dock: reserves screen edge via EWMH _NET_WM_STRUT_PARTIAL + always-on-top (requires xprop/wmctrl).";
#else
    return "Desktop AppBar docking is for Windows & Linux desktops. On Android, open /?mode=sidebar in Split-Screen or Pop-up View.";
#endif
}

bool desktop_dock_start(DesktopDock *dock, const DesktopDockConfig *cfg) {
    if (!dock) return false;
    if (cfg) {
        omni_mutex_lock(&dock->lock);
        dock->cfg = *cfg;
        if (dock->cfg.width_px < 260) dock->cfg.width_px = 260;
        if (dock->cfg.width_px > 800) dock->cfg.width_px = 800;
        omni_mutex_unlock(&dock->lock);
    }
    if (dock->running) {
        desktop_dock_update(dock, &dock->cfg);
        return true;
    }
#ifdef _WIN32
    dock->running = true;
    dock->thread_started = omni_thread_create(&dock->thread, win_dock_thread, dock);
    if (!dock->thread_started) dock->running = false;
    return dock->running;
#elif defined(__linux__) && !defined(__ANDROID__)
    if (!getenv("DISPLAY")) return false;
    pid_t pid = fork();
    if (pid == 0) {
        char cmd[2048];
        int w = dock->cfg.width_px;
        int is_left = (dock->cfg.edge == 1);
        snprintf(cmd, sizeof(cmd),
                 "URL='http://127.0.0.1:%d/?mode=sidebar'; "
                 "PROF='%s/sidebar_profile'; mkdir -p \"$PROF\"; "
                 "BIN=$(command -v chromium || command -v chromium-browser || command -v google-chrome || command -v microsoft-edge || true); "
                 "if [ -n \"$BIN\" ]; then "
                 "  \"$BIN\" --app=\"$URL\" --user-data-dir=\"$PROF\" --window-size=%d,1080 & "
                 "  sleep 2; "
                 "  WID=$(wmctrl -l 2>/dev/null | grep -i 'OmniView Sidebar' | awk '{print $1}' | head -n1); "
                 "  if [ -n \"$WID\" ]; then "
                 "    SW=$(xrandr 2>/dev/null | awk '/\\*/{split($1,a,\"x\"); print a[1]; exit}'); "
                 "    SH=$(xrandr 2>/dev/null | awk '/\\*/{split($1,a,\"x\"); print a[2]; exit}'); "
                 "    SW=${SW:-1920}; SH=${SH:-1080}; "
                 "    XPOS=%s; "
                 "    wmctrl -i -r \"$WID\" -e \"0,$XPOS,0,%d,$SH\" 2>/dev/null; "
                 "    %s "
                 "    %s "
                 "  fi; wait; "
                 "fi",
                 dock->hub_port, dock->db ? dock->db->data_dir : ".",
                 w, is_left ? "0" : "$((SW - W))", w,
                 dock->cfg.always_on_top ? "wmctrl -i -r \"$WID\" -b add,above,sticky 2>/dev/null;" : "",
                 dock->cfg.reserve_workarea
                     ? (is_left ? "xprop -id \"$WID\" -f _NET_WM_STRUT_PARTIAL 32c -set _NET_WM_STRUT_PARTIAL \"$W,0,0,0,0,$SH,0,0,0,0,0,0\" 2>/dev/null;"
                                : "xprop -id \"$WID\" -f _NET_WM_STRUT_PARTIAL 32c -set _NET_WM_STRUT_PARTIAL \"0,$W,0,0,0,0,0,$SH,0,0,0,0\" 2>/dev/null;")
                     : "");
        /* Replace $W placeholder cleanly via env */
        char wenv[32]; snprintf(wenv, sizeof(wenv), "%d", w);
        setenv("W", wenv, 1);
        execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);
        _exit(1);
    } else if (pid > 0) {
        dock->child_pid = (int)pid;
        dock->running = true;
        return true;
    }
    return false;
#else
    return false;
#endif
}

void desktop_dock_update(DesktopDock *dock, const DesktopDockConfig *cfg) {
    if (!dock || !cfg) return;
    omni_mutex_lock(&dock->lock);
    dock->cfg = *cfg;
    if (dock->cfg.width_px < 260) dock->cfg.width_px = 260;
    if (dock->cfg.width_px > 800) dock->cfg.width_px = 800;
    omni_mutex_unlock(&dock->lock);
#ifdef _WIN32
    if (dock->running && dock->hwnd) {
        PostMessageA((HWND)dock->hwnd, WM_DOCK_UPDATE, 0, 0);
    }
#endif
}

void desktop_dock_stop(DesktopDock *dock) {
    if (!dock || !dock->running) return;
#ifdef _WIN32
    if (dock->hwnd) {
        PostMessageA((HWND)dock->hwnd, WM_DOCK_CLOSE, 0, 0);
    }
    if (dock->thread_started) {
        omni_thread_join(dock->thread);
        dock->thread_started = false;
    }
    dock->running = false;
#elif defined(__linux__) && !defined(__ANDROID__)
    if (dock->child_pid > 0) {
        kill((pid_t)dock->child_pid, SIGTERM);
        waitpid((pid_t)dock->child_pid, NULL, WNOHANG);
        dock->child_pid = 0;
    }
    dock->running = false;
#else
    dock->running = false;
#endif
}

bool desktop_dock_is_running(DesktopDock *dock) {
    return dock ? dock->running : false;
}

void desktop_dock_destroy(DesktopDock *dock) {
    desktop_dock_stop(dock);
    omni_mutex_destroy(&dock->lock);
}
