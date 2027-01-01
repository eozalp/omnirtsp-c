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
#define DOCK_HDR_H       32
#define DOCK_GRIP_S      6

typedef struct {
    DesktopDock *dock;
    HWND hwnd;
    HWND browser_hwnd;
    bool appbar_registered;
    bool dragging;
    int drag_start_pos;
    int drag_start_sz;
    RECT btn_left;
    RECT btn_right;
    RECT btn_top;
    RECT btn_bottom;
    RECT btn_minus;
    RECT btn_plus;
    RECT btn_close;
    int last_b_x;
    int last_b_y;
    int last_b_w;
    int last_b_h;
    bool last_b_top;
    bool browser_styled;
} WinDockState;

static bool edge_is_horiz(int edge) { return edge == 2 || edge == 3; }

static BOOL CALLBACK enum_browser_proc(HWND h, LPARAM lp) {
    HWND *out = (HWND *)lp;
    if (*out) return FALSE;
    if (!IsWindowVisible(h)) return TRUE;
    char title[256] = {0};
    GetWindowTextA(h, title, sizeof(title));
    if (strstr(title, "OmniView Sidebar") != NULL) {
        *out = h;
        return FALSE;
    }
    return TRUE;
}

static void launch_win_browser_sidebar(DesktopDock *dock, RECT content_rc) {
    char url[256], prof[700], args[1200];
    snprintf(url, sizeof(url), "http://127.0.0.1:%d/?mode=sidebar", dock->hub_port);
    snprintf(prof, sizeof(prof), "%s\\sidebar_profile", dock->db ? dock->db->data_dir : ".");
    omni_mkdir_p(prof);

    int w = content_rc.right - content_rc.left;
    int h = content_rc.bottom - content_rc.top;
    if (w < 140) w = 380;
    if (h < 140) h = 600;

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
    ShellExecuteA(NULL, "open", url, NULL, NULL, SW_SHOWNORMAL);
}

static void win_dock_position_browser(WinDockState *st, bool force) {
    if (!st->browser_hwnd || !IsWindow(st->browser_hwnd)) {
        st->browser_styled = false;
        HWND found = NULL;
        EnumWindows(enum_browser_proc, (LPARAM)&found);
        if (found && found != st->hwnd) {
            st->browser_hwnd = found;
            st->dock->browser_hwnd = (void *)found;
            LONG style = GetWindowLongA(found, GWL_STYLE);
            style &= ~(WS_CAPTION | WS_THICKFRAME | WS_MINIMIZEBOX | WS_MAXIMIZEBOX);
            style |= WS_POPUP;
            SetWindowLongA(found, GWL_STYLE, style);
            LONG ex = GetWindowLongA(found, GWL_EXSTYLE);
            ex |= WS_EX_TOOLWINDOW;
            SetWindowLongA(found, GWL_EXSTYLE, ex);
            st->browser_styled = true;
            force = true;
        }
    }
    if (!st->browser_hwnd || !IsWindow(st->browser_hwnd)) return;

    /* If browser went monitor-fullscreen, do not force-shrink it back */
    RECT br;
    GetWindowRect(st->browser_hwnd, &br);
    HMONITOR mon = MonitorFromWindow(st->hwnd, MONITOR_DEFAULTTOPRIMARY);
    MONITORINFO mi; memset(&mi, 0, sizeof(mi)); mi.cbSize = sizeof(mi);
    GetMonitorInfoA(mon, &mi);
    if ((br.right - br.left) >= (mi.rcMonitor.right - mi.rcMonitor.left) - 4 &&
        (br.bottom - br.top) >= (mi.rcMonitor.bottom - mi.rcMonitor.top) - 4) {
        return;
    }

    RECT wr;
    GetWindowRect(st->hwnd, &wr);
    int edge = st->dock->cfg.edge;
    int left = wr.left + (edge == 0 ? DOCK_GRIP_S : 0);
    int right = wr.right - (edge == 1 ? DOCK_GRIP_S : 0);
    int top = wr.top + DOCK_HDR_H + (edge == 3 ? DOCK_GRIP_S : 0);
    int bottom = wr.bottom - (edge == 2 ? DOCK_GRIP_S : 0);
    int w = right - left;
    int h = bottom - top;
    if (w < 80 || h < 80) return;

    bool topmost = st->dock->cfg.always_on_top;
    /* CRITICAL PERF FIX: Do NOT call SetWindowPos/SWP_FRAMECHANGED when nothing moved! */
    if (!force &&
        br.left == left && br.top == top &&
        (br.right - br.left) == w && (br.bottom - br.top) == h &&
        st->last_b_x == left && st->last_b_y == top &&
        st->last_b_w == w && st->last_b_h == h &&
        st->last_b_top == topmost) {
        return;
    }

    st->last_b_x = left; st->last_b_y = top;
    st->last_b_w = w; st->last_b_h = h;
    st->last_b_top = topmost;
    HWND insert_after = topmost ? HWND_TOPMOST : HWND_TOP;
    UINT flags = SWP_NOACTIVATE | SWP_SHOWWINDOW | (force ? SWP_FRAMECHANGED : 0);
    SetWindowPos(st->browser_hwnd, insert_after, left, top, w, h, flags);
}

static void win_dock_apply_layout(WinDockState *st) {
    DesktopDockConfig cfg;
    omni_mutex_lock(&st->dock->lock);
    cfg = st->dock->cfg;
    omni_mutex_unlock(&st->dock->lock);

    if (cfg.edge < 0 || cfg.edge > 3) cfg.edge = 0;
    if (cfg.width_px < 140) cfg.width_px = 140;
    if (cfg.width_px > 800) cfg.width_px = 800;

    /* Select target monitor (0 = primary, 1+ = secondary monitor via EnumDisplayMonitors) */
    RECT mon_rc = { 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN) };
    struct { int target; int idx; RECT rc; bool found; } mctx = { cfg.monitor_index, 0, mon_rc, false };
    /* Pick primary by default, or Nth monitor if monitor_index > 0 */
    if (cfg.monitor_index > 0) {
        HMONITOR hmons[8];
        int hcnt = 0;
        /* Simple deterministic monitor enumeration */
        POINT pts[4] = { { 0, 0 }, { mon_rc.right + 100, 100 }, { -100, 100 }, { 100, mon_rc.bottom + 100 } };
        for (int i = 0; i < 4 && hcnt < 8; i++) {
            HMONITOR hm = MonitorFromPoint(pts[i], MONITOR_DEFAULTTONULL);
            if (!hm) continue;
            bool dup = false;
            for (int j = 0; j < hcnt; j++) if (hmons[j] == hm) dup = true;
            if (!dup) hmons[hcnt++] = hm;
        }
        if (cfg.monitor_index < hcnt) {
            MONITORINFO mi2; memset(&mi2, 0, sizeof(mi2)); mi2.cbSize = sizeof(mi2);
            if (GetMonitorInfoA(hmons[cfg.monitor_index], &mi2)) {
                mctx.rc = mi2.rcMonitor;
                mctx.found = true;
            }
        }
    }
    if (!mctx.found) {
        HMONITOR mon = MonitorFromWindow(st->hwnd, MONITOR_DEFAULTTOPRIMARY);
        MONITORINFO mi; memset(&mi, 0, sizeof(mi)); mi.cbSize = sizeof(mi);
        if (GetMonitorInfoA(mon, &mi)) mctx.rc = mi.rcMonitor;
    }
    mon_rc = mctx.rc;

    RECT target = mon_rc;
    UINT uedge = ABE_RIGHT;
    if (cfg.edge == 1) { /* LEFT */
        uedge = ABE_LEFT;
        target.left = mon_rc.left;
        target.right = mon_rc.left + cfg.width_px;
    } else if (cfg.edge == 2) { /* TOP */
        uedge = ABE_TOP;
        target.top = mon_rc.top;
        target.bottom = mon_rc.top + cfg.width_px;
    } else if (cfg.edge == 3) { /* BOTTOM */
        uedge = ABE_BOTTOM;
        target.bottom = mon_rc.bottom;
        target.top = mon_rc.bottom - cfg.width_px;
    } else { /* RIGHT */
        uedge = ABE_RIGHT;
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
        abd.uEdge = uedge;
        abd.rc = target;
        SHAppBarMessage(ABM_QUERYPOS, &abd);
        if (uedge == ABE_LEFT) abd.rc.right = abd.rc.left + cfg.width_px;
        else if (uedge == ABE_RIGHT) abd.rc.left = abd.rc.right - cfg.width_px;
        else if (uedge == ABE_TOP) abd.rc.bottom = abd.rc.top + cfg.width_px;
        else abd.rc.top = abd.rc.bottom - cfg.width_px;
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
    win_dock_position_browser(st, true);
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

static bool point_in_grip(WinDockState *st, int x, int y) {
    RECT cr;
    GetClientRect(st->hwnd, &cr);
    int edge = st->dock->cfg.edge;
    if (edge == 0) return x >= 0 && x <= DOCK_GRIP_S + 2;
    if (edge == 1) return x >= (cr.right - DOCK_GRIP_S - 2) && x <= cr.right;
    if (edge == 2) return y >= (cr.bottom - DOCK_GRIP_S - 2) && y <= cr.bottom;
    return y >= 0 && y <= DOCK_GRIP_S + 2;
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
        }
        return 0;

    case WM_DOCK_UPDATE:
        win_dock_apply_layout(st);
        return 0;

    case WM_DOCK_CLOSE:
        DestroyWindow(hwnd);
        return 0;

    case WM_TIMER:
        if (wp == DOCK_TIMER_ID) win_dock_position_browser(st, false);
        return 0;

    case WM_SETCURSOR: {
        POINT pt; GetCursorPos(&pt); ScreenToClient(hwnd, &pt);
        if (point_in_grip(st, pt.x, pt.y)) {
            SetCursor(LoadCursorA(NULL, edge_is_horiz(st->dock->cfg.edge) ? IDC_SIZENS : IDC_SIZEWE));
            return TRUE;
        }
        break;
    }

    case WM_LBUTTONDOWN: {
        int x = (short)LOWORD(lp);
        int y = (short)HIWORD(lp);
        POINT pt = { x, y };
        if (point_in_grip(st, x, y)) {
            st->dragging = true;
            POINT spt; GetCursorPos(&spt);
            st->drag_start_pos = edge_is_horiz(st->dock->cfg.edge) ? spt.y : spt.x;
            st->drag_start_sz = st->dock->cfg.width_px;
            SetCapture(hwnd);
            return 0;
        }
        if (PtInRect(&st->btn_left, pt)) {
            st->dock->cfg.edge = 1; win_dock_apply_layout(st); win_dock_save_cfg(st); return 0;
        }
        if (PtInRect(&st->btn_right, pt)) {
            st->dock->cfg.edge = 0; win_dock_apply_layout(st); win_dock_save_cfg(st); return 0;
        }
        if (PtInRect(&st->btn_top, pt)) {
            st->dock->cfg.edge = 2;
            if (st->dock->cfg.width_px > 340) st->dock->cfg.width_px = 230;
            win_dock_apply_layout(st); win_dock_save_cfg(st); return 0;
        }
        if (PtInRect(&st->btn_bottom, pt)) {
            st->dock->cfg.edge = 3;
            if (st->dock->cfg.width_px > 340) st->dock->cfg.width_px = 230;
            win_dock_apply_layout(st); win_dock_save_cfg(st); return 0;
        }
        if (PtInRect(&st->btn_minus, pt)) {
            st->dock->cfg.width_px -= 40;
            if (st->dock->cfg.width_px < 140) st->dock->cfg.width_px = 140;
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
            int edge = st->dock->cfg.edge;
            int cur = edge_is_horiz(edge) ? spt.y : spt.x;
            int delta = cur - st->drag_start_pos;
            int nsz = (edge == 0 || edge == 3) ? (st->drag_start_sz - delta) : (st->drag_start_sz + delta);
            if (nsz < 140) nsz = 140;
            if (nsz > 800) nsz = 800;
            if (nsz != st->dock->cfg.width_px) {
                st->dock->cfg.width_px = nsz;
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
        int edge = st->dock->cfg.edge;

        HBRUSH bg = CreateSolidBrush(RGB(11, 18, 32));
        FillRect(hdc, &cr, bg);
        DeleteObject(bg);

        /* Inner cyan drag-resize grip */
        RECT grip = cr;
        if (edge == 0) grip.right = DOCK_GRIP_S;
        else if (edge == 1) grip.left = cr.right - DOCK_GRIP_S;
        else if (edge == 2) grip.top = cr.bottom - DOCK_GRIP_S;
        else grip.bottom = DOCK_GRIP_S;
        HBRUSH gbr = CreateSolidBrush(RGB(34, 211, 238));
        FillRect(hdc, &grip, gbr);
        DeleteObject(gbr);

        /* Header bar */
        int htop = (edge == 3) ? DOCK_GRIP_S : 0;
        RECT hdr = {
            cr.left + (edge == 0 ? DOCK_GRIP_S : 0), htop,
            cr.right - (edge == 1 ? DOCK_GRIP_S : 0), htop + DOCK_HDR_H
        };
        HBRUSH hbr = CreateSolidBrush(RGB(17, 26, 46));
        FillRect(hdc, &hdr, hbr);
        DeleteObject(hbr);

        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, RGB(241, 245, 249));
        RECT tr = { hdr.left + 8, htop + 4, hdr.right - 186, htop + DOCK_HDR_H - 4 };
        DrawTextA(hdc, "OmniView", -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        int bx = hdr.right - 182;
        int by = htop + 4, bw = 23, bh = 24, gap = 3;
        SetRect(&st->btn_left,   bx, by, bx + bw, by + bh); bx += bw + gap;
        SetRect(&st->btn_right,  bx, by, bx + bw, by + bh); bx += bw + gap;
        SetRect(&st->btn_top,    bx, by, bx + bw, by + bh); bx += bw + gap;
        SetRect(&st->btn_bottom, bx, by, bx + bw, by + bh); bx += bw + gap;
        SetRect(&st->btn_minus,  bx, by, bx + bw, by + bh); bx += bw + gap;
        SetRect(&st->btn_plus,   bx, by, bx + bw, by + bh); bx += bw + gap;
        SetRect(&st->btn_close,  bx, by, bx + bw, by + bh);

        const RECT *btns[7] = {
            &st->btn_left, &st->btn_right, &st->btn_top, &st->btn_bottom,
            &st->btn_minus, &st->btn_plus, &st->btn_close
        };
        const char *lbls[7] = { "L", "R", "T", "B", "-", "+", "X" };
        const int edge_map[4] = { 1, 0, 2, 3 };
        for (int i = 0; i < 7; i++) {
            bool active = (i < 4 && edge == edge_map[i]);
            HBRUSH b = CreateSolidBrush(i == 6 ? RGB(127, 29, 29) : (active ? RGB(14, 116, 144) : RGB(30, 41, 59)));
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

static void enable_win_high_dpi(void) {
    HMODULE u32 = GetModuleHandleA("user32.dll");
    if (!u32) return;
    typedef BOOL (WINAPI *fn_dpi_ctx_t)(void *);
    fn_dpi_ctx_t fn = (fn_dpi_ctx_t)GetProcAddress(u32, "SetProcessDpiAwarenessContext");
    if (fn) {
        /* DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = (HANDLE)-4 */
        fn((void *)(intptr_t)-4);
    } else {
        SetProcessDPIAware();
    }
}

#define WM_TRAY_ICON   (WM_APP + 201)
#define ID_TRAY_OPEN   3001
#define ID_TRAY_DOCK   3002
#define ID_TRAY_EXIT   3003

static LRESULT CALLBACK win_tray_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    DesktopDock *dock = (DesktopDock *)GetWindowLongPtrA(hwnd, GWLP_USERDATA);
    if (msg == WM_NCCREATE) {
        CREATESTRUCTA *cs = (CREATESTRUCTA *)lp;
        SetWindowLongPtrA(hwnd, GWLP_USERDATA, (LONG_PTR)cs->lpCreateParams);
        return TRUE;
    }
    if (!dock) return DefWindowProcA(hwnd, msg, wp, lp);

    if (msg == WM_TRAY_ICON) {
        if (lp == WM_LBUTTONDBLCLK) {
            char url[128]; snprintf(url, sizeof(url), "http://127.0.0.1:%d/", dock->hub_port);
            ShellExecuteA(NULL, "open", url, NULL, NULL, SW_SHOWNORMAL);
        } else if (lp == WM_RBUTTONUP) {
            POINT pt; GetCursorPos(&pt);
            HMENU menu = CreatePopupMenu();
            AppendMenuA(menu, MF_STRING, ID_TRAY_OPEN, "Open OmniView Cameras");
            AppendMenuA(menu, MF_STRING, ID_TRAY_DOCK,
                        dock->running ? "Unpin Screen Edge Sidebar" : "Pin Cameras to Screen Edge");
            AppendMenuA(menu, MF_SEPARATOR, 0, NULL);
            AppendMenuA(menu, MF_STRING, ID_TRAY_EXIT, "Exit OmniView (Save Recordings)");
            SetForegroundWindow(hwnd);
            TrackPopupMenu(menu, TPM_BOTTOMALIGN | TPM_LEFTALIGN, pt.x, pt.y, 0, hwnd, NULL);
            DestroyMenu(menu);
        }
        return 0;
    } else if (msg == WM_COMMAND) {
        UINT id = LOWORD(wp);
        if (id == ID_TRAY_OPEN) {
            char url[128]; snprintf(url, sizeof(url), "http://127.0.0.1:%d/", dock->hub_port);
            ShellExecuteA(NULL, "open", url, NULL, NULL, SW_SHOWNORMAL);
        } else if (id == ID_TRAY_DOCK) {
            DesktopDockConfig c;
            omni_mutex_lock(&dock->lock); c = dock->cfg; omni_mutex_unlock(&dock->lock);
            c.enabled = !dock->running;
            if (dock->db) db_set_dock_config(dock->db, &c);
            if (c.enabled) desktop_dock_start(dock, &c);
            else desktop_dock_stop(dock);
        } else if (id == ID_TRAY_EXIT) {
            if (dock->shutdown_flag) *(dock->shutdown_flag) = true;
            DestroyWindow(hwnd);
        }
        return 0;
    } else if (msg == WM_DESTROY) {
        NOTIFYICONDATAA nid; memset(&nid, 0, sizeof(nid));
        nid.cbSize = sizeof(nid); nid.hWnd = hwnd; nid.uID = 1;
        Shell_NotifyIconA(NIM_DELETE, &nid);
        dock->tray_hwnd = NULL;
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

static void *win_tray_thread(void *arg) {
    DesktopDock *dock = (DesktopDock *)arg;
    enable_win_high_dpi();
    WNDCLASSA wc; memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = win_tray_wndproc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "OmniViewTrayHost";
    RegisterClassA(&wc);
    HWND hwnd = CreateWindowExA(0, wc.lpszClassName, "OmniView Tray", 0, 0, 0, 0, 0, NULL, NULL, wc.hInstance, dock);
    if (!hwnd) return NULL;
    dock->tray_hwnd = (void *)hwnd;
    NOTIFYICONDATAA nid; memset(&nid, 0, sizeof(nid));
    nid.cbSize = sizeof(nid);
    nid.hWnd = hwnd;
    nid.uID = 1;
    nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    nid.uCallbackMessage = WM_TRAY_ICON;
    nid.hIcon = LoadIconA(NULL, IDI_SHIELD);
    omni_strlcpy(nid.szTip, "OmniView Cameras (Right-click for menu)", sizeof(nid.szTip));
    Shell_NotifyIconA(NIM_ADD, &nid);
    MSG m;
    while (GetMessageA(&m, NULL, 0, 0) > 0) {
        TranslateMessage(&m);
        DispatchMessageA(&m);
    }
    return NULL;
}

static void *win_dock_thread(void *arg) {
    DesktopDock *dock = (DesktopDock *)arg;
    enable_win_high_dpi();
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
    SetTimer(hwnd, DOCK_TIMER_ID, 600, NULL);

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
    return "Windows AppBar active: reserves Left/Right/Top/Bottom edge, pushes other apps aside, drag cyan bar to resize.";
#elif defined(__linux__) && !defined(__ANDROID__)
    return "Linux X11 Dock: reserves Left/Right/Top/Bottom edge via _NET_WM_STRUT_PARTIAL + always-on-top (xprop/wmctrl).";
#else
    return "Desktop AppBar docking is for Windows & Linux desktops. On Android, open /?mode=sidebar in Split-Screen or Pop-up View.";
#endif
}

bool desktop_dock_start(DesktopDock *dock, const DesktopDockConfig *cfg) {
    if (!dock) return false;
    if (cfg) {
        omni_mutex_lock(&dock->lock);
        dock->cfg = *cfg;
        if (dock->cfg.edge < 0 || dock->cfg.edge > 3) dock->cfg.edge = 0;
        if (dock->cfg.width_px < 140) dock->cfg.width_px = 140;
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
        int sz = dock->cfg.width_px;
        int e = dock->cfg.edge;
        const char *geom = (e == 1) ? "0,0,0,$W,$SH" :
                           (e == 2) ? "0,0,0,$SW,$W" :
                           (e == 3) ? "0,0,$((SH-W)),$SW,$W" :
                                      "0,$((SW-W)),0,$W,$SH";
        const char *strut = (e == 1) ? "$W,0,0,0,0,$SH,0,0,0,0,0,0" :
                            (e == 2) ? "0,0,$W,0,0,0,0,0,0,$SW,0,0" :
                            (e == 3) ? "0,0,0,$W,0,0,0,0,0,0,0,$SW" :
                                       "0,$W,0,0,0,0,0,$SH,0,0,0,0";
        snprintf(cmd, sizeof(cmd),
                 "URL='http://127.0.0.1:%d/?mode=sidebar'; "
                 "PROF='%s/sidebar_profile'; mkdir -p \"$PROF\"; "
                 "BIN=$(command -v chromium || command -v chromium-browser || command -v google-chrome || command -v microsoft-edge || true); "
                 "if [ -n \"$BIN\" ]; then "
                 "  \"$BIN\" --app=\"$URL\" --user-data-dir=\"$PROF\" --window-size=%d,600 & "
                 "  sleep 2; "
                 "  WID=$(wmctrl -l 2>/dev/null | grep -i 'OmniView Sidebar' | awk '{print $1}' | head -n1); "
                 "  if [ -n \"$WID\" ]; then "
                 "    SW=$(xrandr 2>/dev/null | awk '/\\*/{split($1,a,\"x\"); print a[1]; exit}'); "
                 "    SH=$(xrandr 2>/dev/null | awk '/\\*/{split($1,a,\"x\"); print a[2]; exit}'); "
                 "    SW=${SW:-1920}; SH=${SH:-1080}; "
                 "    wmctrl -i -r \"$WID\" -e \"%s\" 2>/dev/null; "
                 "    %s "
                 "    %s "
                 "  fi; wait; "
                 "fi",
                 dock->hub_port, dock->db ? dock->db->data_dir : ".",
                 sz, geom,
                 dock->cfg.always_on_top ? "wmctrl -i -r \"$WID\" -b add,above,sticky 2>/dev/null;" : "",
                 dock->cfg.reserve_workarea
                     ? "xprop -id \"$WID\" -f _NET_WM_STRUT_PARTIAL 32c -set _NET_WM_STRUT_PARTIAL \"$STRUT\" 2>/dev/null;"
                     : "");
        char wenv[32]; snprintf(wenv, sizeof(wenv), "%d", sz);
        setenv("W", wenv, 1);
        setenv("STRUT", strut, 1);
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
    if (dock->cfg.edge < 0 || dock->cfg.edge > 3) dock->cfg.edge = 0;
    if (dock->cfg.width_px < 140) dock->cfg.width_px = 140;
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

void desktop_tray_start(DesktopDock *dock, volatile bool *shutdown_flag) {
    if (!dock) return;
#ifdef _WIN32
    dock->shutdown_flag = shutdown_flag;
    if (!dock->tray_started) {
        dock->tray_started = omni_thread_create(&dock->tray_thread, win_tray_thread, dock);
    }
#else
    (void)shutdown_flag;
#endif
}

void desktop_tray_stop(DesktopDock *dock) {
    if (!dock) return;
#ifdef _WIN32
    if (dock->tray_hwnd) PostMessageA((HWND)dock->tray_hwnd, WM_CLOSE, 0, 0);
    if (dock->tray_started) {
        omni_thread_join(dock->tray_thread);
        dock->tray_started = false;
    }
#endif
}

void desktop_dock_destroy(DesktopDock *dock) {
    desktop_dock_stop(dock);
    desktop_tray_stop(dock);
    omni_mutex_destroy(&dock->lock);
}
