# OmniView RTSP — Portable Pure-C NVR Hub (`omnirtsp-c`)

Turn any **Windows PC**, **Linux computer / Raspberry Pi**, or **Android phone (Termux)** into a fast, private, zero-cloud **multi-camera security recorder (NVR)** accessible from any phone, tablet, or computer on your **home or office intranet (LAN / Wi-Fi / VPN)**.

> This is the portable **Pure C11** cross-platform port of [`eozalp/Omnirtsp-`](https://github.com/eozalp/Omnirtsp-), featuring the same Obsidian Studio dark UI and full NVR capabilities in a single lightweight native executable.

---

## Quick Start for Non-Technical Users (Zero Tech Knowledge Needed)

### Windows (Easiest — Double-Click Only!)

1. **Download the Ready-to-Run Windows Folder**
   - Go to the **Actions** tab on GitHub → open the latest green **Build & Test** run → download **`omnirtsp-windows-x64-portable`** and unzip it anywhere (for example, `C:\OmniView`).
2. **Start OmniView**
   - Double-click **`START_OMNIVIEW.bat`**.
   - Your web browser will automatically open **`http://127.0.0.1:8088`**.
3. **Sign In**
   - **Username:** `admin`
   - **Password:** `omniview`
   - *(Tip: Change your password right away under the **Hub** tab!)*
4. **Watch from Your Phone or Another PC on the Same Wi-Fi / Intranet**
   - Click the **Hub** tab in the app.
   - Click the blue address pill (for example `http://192.168.1.50:8088`) to copy it, and open that address in Chrome/Safari on any phone or computer on your network.
5. **Stop Safely**
   - Click **Close App** in the top-right corner of the web page, **or** double-click **`STOP_OMNIVIEW.bat`**. All active video recordings are cleanly saved before closing.
6. **Optional: Auto-Start When Windows Turns On**
   - Double-click **`INSTALL_WINDOWS_SERVICE.bat`** (click **Yes** when Windows asks for Administrator permission).
   - To remove auto-start later, double-click **`UNINSTALL_WINDOWS_SERVICE.bat`**.

---

### Linux & Android Termux (One Command)

```bash
chmod +x start.sh stop.sh install_linux_service.sh
./start.sh
```
- Open **`http://127.0.0.1:8088`** (or the LAN address printed on screen).
- To stop safely: `./stop.sh`
- To run 24/7 as a Linux background service (`systemd`): `./install_linux_service.sh`

---

## Everyday Usage Guide

### 1. Adding Your Cameras
- Click **Discover** → **Scan Network (/24)** to automatically find ONVIF & RTSP cameras on your Wi-Fi/LAN, then click **Add**.
- Or click **+ Add Camera** on the **Live** tab and enter your camera's `rtsp://...` address, username, and password.

### 2. Moving a PTZ Camera (While Watching Live!)
- Click **PTZ** on any camera card.
- The PTZ control bar opens **directly underneath the live video** (never covering the picture!).
- **Press and hold** the arrows (`▲ ▼ ◄ ►`, `Z+`, `Z-`) while watching the camera move in real time; **release** to stop automatically, or click **Go To Home** / saved camera presets.

### 3. Choosing Where Recordings Are Saved, Chunk Length & Retention
- Open the **Storage** tab:
  - **Recording Chunk Length (`1m` – `24h`):** Tap a preset (`1m`, `5m`, `15m`, `30m`, `1h`, `6h`, `24h`) or enter custom Hours & Minutes.
  - **Rolling Auto-Retention:** Keep recordings for `1h`, `12h`, `24h`, `3d`, `7d`, `30d`, or `Unlimited`. Older clips are automatically deleted when expired or when free disk space drops below **Min Free MB**.
  - **Local Save Folder:** Click **Browse Folders** to visually pick any drive/folder (`C:\Recordings`, USB drive, NAS mount, etc.), create new folders with **+ Folder**, and click **Use Folder**.
  - **Cloud & NAS Backup:** Choose **AWS S3 / MinIO / R2**, **WebDAV / Nextcloud**, **FTP / SFTP / HTTP Gateway**, **SMB / CIFS** (native Windows UNC), **Webhook REST**, or **Google Drive**, then click **Test Connection** and **Save All Storage Settings**.

### 4. Watching Recorded Footage
- Open the **Timeline** tab.
- Click anywhere on the colored timeline bar to jump directly to that moment (Blue = Manual, Red = Motion Alert, Green = Scheduled).
- Filter by **Camera**, **Trigger**, or **Date**, jump between motion events with **`< Motion` / `Motion >`**, adjust speed (`0.5x – 8x`), or switch **Fit/Crop** & **Fullscreen**.

---

## Building from Source (For Developers)

### Windows (MinGW-w64 or Visual Studio MSVC)
Double-click **`build_windows.bat`**, or run CMake:
```bat
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

### Linux (Ubuntu / Debian / Raspberry Pi)
```bash
sudo apt install build-essential pkg-config libsqlite3-dev libcurl4-openssl-dev libssl-dev libssh2-1-dev libturbojpeg0-dev libavcodec-dev libavformat-dev libswscale-dev libavdevice-dev libavutil-dev
make
make test
```

### Android Termux
```bash
pkg install clang make pkg-config sqlite libcurl openssl libssh2 libjpeg-turbo
# Optional: pkg install ffmpeg   (enables live in-memory H.264 decode & motion detection)
make
make test
```

---

## Technical Architecture

- **Language:** Pure C11 (`-Wall -Wextra`, 0 warnings, UBSan-verified, `38/38` unit tests)
- **Database:** SQLite3 (`WAL` mode, indexed ACID tables)
- **Video & Recording:** Pure-C RTSP 1.0 (`TCP`/`UDP`/`AUTO`, Basic/Digest auth), RTP H.264 depacketizer (`STAP-A`/`FU-A`), crash-proof **Fragmented MP4 (`fMP4`)** muxer, RFC 6455 **WebSocket fMP4 (MSE)** live browser streaming, optional `libavcodec`/`libswscale`/`libturbojpeg` persistent decoder & `64x36` BT.601 motion detection.
- **Networking & Security:** 16-worker bounded HTTP thread pool + detached WebSocket/MJPEG stream threads, optional **OpenSSL HTTPS/WSS** (`--tls-cert` / `--tls-key`), salted **PBKDF2-HMAC-SHA256** login + `HttpOnly` & token sessions, SHA-256 revocable API keys, IP rate limiting, VPN/LAN access scope filtering, HTTP `Range` (`206 Partial Content`) 64-bit seeking, and ONVIF SOAP 1.2 (`WS-Security` + `HTTP Digest` + `Clock Skew` + `GetCapabilities`).

### Command-Line Options
```text
./omnirtsp [options]
  --data-dir <path>      Data/recordings directory (default: ./omniview_data)
  --port <port>          Remote Hub HTTP/HTTPS port (default: 8088)
  --node                 Start built-in Camera Node RTSP (:8554) & Control (:8555)
  --tls-cert <pem>       Enable HTTPS/WSS with PEM certificate
  --tls-key <pem>        TLS private key PEM
  --reset-password <p>   Reset Remote Hub admin password
  --install-service      (Windows) Install auto-start Windows Service
  --remove-service       (Windows) Uninstall Windows Service
```
