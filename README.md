# OmniView RTSP (`omnirtsp-c`) — Ultra-Fast Pure-C11 Portable NVR & Camera Hub

[![Build & Test](https://github.com/eozalp/omnirtsp-c/actions/workflows/build.yml/badge.svg)](https://github.com/eozalp/omnirtsp-c/actions/workflows/build.yml)
[![Latest Release](https://img.shields.io/github/v/release/eozalp/omnirtsp-c)](https://github.com/eozalp/omnirtsp-c/releases/latest)
[![Language](https://img.shields.io/badge/language-Pure%20C11-blue.svg)](#architecture--c-performance)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20Termux-lightgrey.svg)](#downloads-ready-to-run)

Turn any **Windows PC**, **Linux machine / Raspberry Pi**, or **Android device (Termux)** into a **zero-latency, zero-cloud, multi-camera NVR** built from scratch in **Pure C11**.

Designed for **shops, offices, and homes** where you work on your computer while keeping an eye on your cameras on the side — with **minimal CPU/RAM usage**, **crash-proof 24/7 recording**, and **instant playback** when you need to check what happened.

> Portable Pure-C11 cross-platform port of [`eozalp/Omnirtsp-`](https://github.com/eozalp/Omnirtsp-) with the same Obsidian Studio dark UI (full **English / Turkish** support) compiled into a single self-contained native binary.

---

## Downloads (Ready to Run — Zero Setup)

Grab the latest prebuilt release from **[GitHub Releases](https://github.com/eozalp/omnirtsp-c/releases/latest)**:

| Package | Best For | What's Inside |
|---|---|---|
| **`omnirtsp-vX.Y.Z-windows-x64-single.exe`** (~12.8 MB) | **Easiest Windows install** | **Single `.exe`, zero DLLs, zero black console window.** Includes SQLite3, OpenSSL, libcurl (S3/WebDAV/FTP/GDrive), libssh2 (SFTP), libturbojpeg, Windows SMB, System Tray, Desktop Sidebar Dock, and Web UI. Copy anywhere and double-click. |
| **`omnirtsp-vX.Y.Z-windows-x64-portable.zip`** (~67 MB) | **Windows + Motion Detection / Snapshots** | Everything above **plus bundled FFmpeg** (native keyframe decoding for motion detection & JPEG snapshots) and one-click `.bat` launch/service scripts. |
| **`omnirtsp-vX.Y.Z-linux-x86_64-portable.tar.gz`** (~95 MB) | **Linux x86_64** | Self-contained binary + all native shared libraries in `lib/`, `start.sh`, `stop.sh`, and `install_linux_service.sh` (`systemd`). |

---

## Quick Start (Zero Technical Knowledge Needed)

### Windows
1. Download **`omnirtsp-*-windows-x64-single.exe`** (or unzip the portable bundle).
2. **Double-click `omnirtsp.exe`** (or `START_OMNIVIEW.bat`).
   - Runs **silently in the Windows System Tray** (shield icon near the clock) with **no black console window**.
   - Your browser opens automatically to **`http://127.0.0.1:8088`**.
3. Sign in with the default account:
   - **Username:** `admin`
   - **Password:** `omniview` *(change anytime in **Settings**)*
4. **Right-click the System Tray icon** to open the dashboard, pin/unpin the Screen Edge Sidebar, or exit cleanly (saving all active recordings).
5. **Auto-Start with Windows:** Toggle **"Start OmniView automatically when computer turns on"** in **Settings**, or run `INSTALL_WINDOWS_SERVICE.bat` as Administrator.

### Linux & Android Termux
```bash
chmod +x start.sh stop.sh install_linux_service.sh
./start.sh
```
Open **`http://127.0.0.1:8088`** (or any LAN IP listed in **Settings**). Stop safely with `./stop.sh` or click **Turn Off** in the Web UI.

---

## Everyday Features (Built for Real Shop & Office Use)

### Live Multi-Camera Awareness
- **Real-Time H.264 & H.265 (HEVC) Streaming:** Pure-C RTSP → Fragmented MP4 (`fMP4`) → WebSocket MSE directly into your browser with **zero re-encoding** and **zero per-frame heap allocations**.
- **Flexible Layouts:** Switch between **Auto**, **1-Col**, **2-Col**, and **Side-by-Side** rows.
- **Full View + Digital Zoom & Pan:** Click any camera to expand it, scroll to zoom **1.0x–5.0x**, drag to pan, double-click to reset, or go true **Full Screen** (`Esc` returns to all cameras).
- **Windows Desktop Sidebar (AppBar Dock):** Pin your cameras to the **Left, Right, Top, or Bottom** edge of any monitor (**Multi-Monitor** supported). Reserves real desktop space so maximized apps never cover your cameras, stays **Always-on-Top**, and lets you drag the cyan grip bar to resize.
- **Non-Obscuring PTZ Controls:** Click **Move** to open ONVIF PTZ controls (`▲ ▼ ◄ ►`, `Z+`, `Z-`, Home, Presets) **below** the live video — never covering the picture. Press & hold to move, release to stop.

### Simple 24/7 Recording & Instant Review
- **1-Click 24/7 Shop Mode:** One button turns on continuous 5-minute clip recording across all cameras with automatic 7-day rolling cleanup.
- **Crash-Proof Fragmented MP4 (`fMP4`):** Every recording starts cleanly on an IDR keyframe and flushes every ~2 seconds directly to disk. Even sudden power loss leaves prior footage 100% playable.
- **Visual 24-Hour Timeline:** Pick a date/camera, hover to inspect timestamps, click anywhere on the timeline (or enter `HH:MM` and click **Go to Time**), scrub seamlessly across consecutive clips, skip `±10s`, adjust playback speed (`0.5x–8x`), or **Download MP4** in one click.
- **Custom Local Folder & Cloud/NAS Backup:** Browse visually to save clips to any drive/USB/folder, or auto-sync to **AWS S3 / MinIO / R2**, **WebDAV / Nextcloud**, **FTP / SFTP / HTTP Gateway**, **SMB / CIFS**, **Webhook**, or **Google Drive**.

### Watch From Your Phone (Offline QR)
- Click **QR** in the top bar (or open **Settings**) to scan an **offline pure-C generated QR code** from any phone or tablet on the same Wi-Fi / LAN / VPN — zero internet required.
- Switch the entire UI between **English (`EN`)** and **Turkish (`TR`)** in one click.
- View real-time camera & system logs in the **Embedded System Console** inside **Settings** (with Refresh, Copy, and Clear).

---

## Architecture & C Performance

OmniView RTSP is engineered for bare-metal efficiency with zero bloat:

- **Zero-Allocation Live Streaming Pipeline:**
  - 64-slot pre-allocated fMP4 ring buffer per camera with **pointer-swapped staging buffers** and **pre-framed RFC 6455 WebSocket headers** (`0 malloc/free` per live frame in steady state).
  - Per-camera slot mutexes (`0` global lock contention between cameras during live streaming or recording).
  - 64 KB userspace buffered TCP RTSP reader + RFC 2617 Digest (`qop="auth"`, `opaque`) + dynamic `interleaved` channels + RFC 3550 RTP padding handling + multi-slice timestamp preservation + 1 MB 4K/8MP FU reassembly buffer.
- **Zero-Allocation Direct-to-Disk Recording:**
  - Contiguous reusable sample arena per camera muxer (`0` per-frame `malloc/free`, single `fwrite()` per fragment, per-camera mutex so disk flushes never stall other cameras).
  - Lock-free `active_count == 0` fast path when idle; clip exports run outside all recording locks with zero gap between rotated chunks.
- **Ultra-Low Idle Resource Footprint:**
  - Event-driven condition variables across RTSP, HTTP worker pool, recorder scheduler (15s idle wait), and lazy-spawned cloud upload worker.
  - Demand-driven keyframe-only FFmpeg decode (`0%` decode CPU when motion detection & snapshots are inactive).
  - Compact 512 KB POSIX thread stacks, `-O3 -ffunction-sections -fdata-sections -Wl,--gc-sections -s` builds.
- **Smooth Multi-Camera Browser MSE:**
  - Batch-coalesced `SourceBuffer.appendBuffer()` (eliminates multi-cam GPU IPC queueing) and smooth `playbackRate` catch-up (no hard-seek stutter spirals).

### Measured Benchmarks (`v1.5.0`, ARM64 Termux & x86_64)

| Metric | Measured Result |
|---|---|
| **4 Simultaneous Cameras @ 30fps (WS fMP4)** | `29–32 ms` first-frame latency, **0% frame drop** across all 4 cameras |
| **Single-Camera 1st-Frame Live Latency** | **3.1 ms** |
| **Steady-State Heap Allocs / Live & Recorded Frame** | **0 `malloc` / 0 `free`** |
| **24 Parallel API Requests Burst** | **26 ms total** (`1.08 ms/req`) |
| **Idle Memory Footprint** | **~10 MB RSS** |
| **Stripped Native Binary** | **~270 KB** (dynamic) / **12.8 MB** (zero-DLL static Windows `.exe`) |
| **Automated Unit Tests & Compiler Warnings** | **46+ / 46+ passed**, **0 warnings** (`-std=c11 -O3 -Wall -Wextra`) |

---

## Security & Access Control

- Salted **PBKDF2-HMAC-SHA256** password hashing + constant-time comparisons
- `HttpOnly`, `SameSite=Lax` session cookies + revocable SHA-256 **API keys**
- Per-IP login brute-force rate limiting (5 failures → 60s lockout)
- Network scope controls: **All Interfaces**, **LAN + VPN Only**, or **VPN Only (Tailscale / WireGuard / ZeroTier)**
- Optional native **OpenSSL HTTPS/WSS** (`--tls-cert` / `--tls-key`)

---

## Building From Source

### Linux (Ubuntu / Debian / Raspberry Pi)
```bash
sudo apt install build-essential pkg-config libsqlite3-dev libcurl4-openssl-dev \
  libssl-dev libssh2-1-dev libturbojpeg0-dev libavcodec-dev libavformat-dev \
  libswscale-dev libavdevice-dev libavutil-dev
make
make test
```

### Windows (MSYS2 UCRT64 or MSVC CMake)
```bat
REM Option 1: One-click build script
build_windows.bat

REM Option 2: MSYS2 UCRT64 Make (builds windowless GUI omnirtsp.exe)
mingw32-make CC=gcc OS=Windows_NT
mingw32-make CC=gcc OS=Windows_NT test

REM Option 3: CMake (MSVC or MinGW)
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

### Android Termux
```bash
pkg install clang make pkg-config sqlite libcurl openssl libssh2 libjpeg-turbo
# Optional: pkg install ffmpeg  (enables native decode for motion alerts & snapshots)
make
make test
```

---

## Command-Line Options

```text
omnirtsp [options]
  --data-dir <path>      Data/recordings directory (default: ./omniview_data)
  --port <port>          Remote Hub HTTP/HTTPS port (default: 8088)
  --node                 Also start built-in Camera Node RTSP (:8554) & Control (:8555)
  --sidebar              Launch Always-on-Top Desktop Dock Sidebar (reserves screen edge)
  --no-browser           Start silently in tray without auto-opening browser
  --dock-edge l|r|t|b    Sidebar edge: left, right, top, bottom
  --dock-width <px>      Sidebar size in pixels (140–800, default: 380)
  --tls-cert <pem>       Enable HTTPS/WSS with PEM certificate
  --tls-key <pem>        TLS private key PEM
  --reset-password <p>   Reset Remote Hub admin password
  --install-service      (Windows) Install auto-start Windows Service
  --remove-service       (Windows) Uninstall Windows Service
  --help                 Show help
```
