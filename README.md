# immich-upload-shim

A lightweight, single-file, zero-dependency Python 3 server that implements the **Immich v4 mobile upload & sync protocol** (`immich-ios/4.0.1` verified) so you can use the official Immich iOS/Android app as a free, automatic background photo/video uploader to any NAS or low-RAM ARM board (~17 MB RAM, no PostgreSQL / Redis / ML stack).

## Features

- **Streaming multipart upload** (`POST /api/assets`): streams large photos/videos directly to disk (`YYYY/MM/<filename>`) with constant low RAM usage, preserving original capture timestamps (`fileCreatedAt`).
- **SHA-1 deduplication & Immich v4 Sync** (`POST /api/sync/stream`, `GET/POST/DELETE /api/sync/ack`): persists uploaded assets and sync acks in SQLite (WAL) and emits `AuthUserV2`, `UserV1`, `AssetV2`, and `SyncCompleteV1` so the official Immich v4 mobile app accurately tracks backed-up counts and skips duplicates.
- **Live Photo support**: accepts both `visibility=hidden` motion videos and linked still images (`livePhotoVideoId`).
- **Public-ready authentication**:
  - Salted `scrypt` password hashing (`--set-password`, stored with `chmod 600` in `config.json`).
  - Cryptographically random 256-bit Bearer/Cookie session tokens stored as SHA-256 hashes in SQLite (`sessions`), with `/api/auth/logout` revocation.
  - Per-IP failed-login rate limiting (10 attempts / 5 min -> `429`).
  - Strict `401 Unauthorized` on all non-public endpoints.

## Quick Start

1. Copy `server.py` to `/opt/immich-upload-shim/server.py` and `config.example.json` to `/etc/immich-upload-shim/config.json`.
2. Edit `upload_root`, `state_db`, `log_file`, `user_email`, and `user_name` in `/etc/immich-upload-shim/config.json`.
3. Set your login password interactively (never pass passwords via CLI args):
   ```bash
   python3 /opt/immich-upload-shim/server.py --config /etc/immich-upload-shim/config.json --set-password
   ```
4. Install and start the systemd unit (`systemd/immich-upload-shim.service`), adjusting `User`/`Group` to match your NAS directory owner:
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now immich-upload-shim.service
   ```
5. Behind Nginx (recommended for HTTPS), set `client_max_body_size 0;` and `proxy_request_buffering off;` so large videos stream cleanly.
