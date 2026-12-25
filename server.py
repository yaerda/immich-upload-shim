#!/usr/bin/env python3
"""Minimal streaming Immich v4-compatible upload-only server."""
import argparse
import base64
from collections import defaultdict, deque
from datetime import datetime, timezone
import getpass
import hashlib
import hmac
import json
import logging
import mimetypes
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import sys
import threading
import time
import urllib.parse
import uuid
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CONFIG_PATH = os.environ.get("IMMICH_SHIM_CONFIG", "/etc/immich-upload-shim/config.json")
USER_ID = "11111111-1111-4111-8111-111111111111"
CLUSTER_GROUP_ID = "22222222-2222-4222-8222-222222222222"

IMAGE_EXTS = [
    ".jpg", ".jpeg", ".png", ".heic", ".heif", ".webp", ".gif", ".avif",
    ".bmp", ".tif", ".tiff", ".dng", ".raw", ".cr2", ".cr3", ".nef",
    ".arw", ".raf", ".orf", ".rw2", ".srw", ".insp", ".jxl",
]
VIDEO_EXTS = [
    ".mp4", ".mov", ".m4v", ".3gp", ".avi", ".mkv", ".webm",
    ".mts", ".m2ts", ".ts", ".flv", ".wmv", ".insv",
]
SIDECAR_EXTS = [".xmp"]
VIDEO_EXT_SET = set(VIDEO_EXTS)

PUBLIC_GET_PATHS = {
    "/.well-known/immich",
    "/api/server/ping",
    "/api/server-info/ping",
    "/api/server/version",
    "/api/server-info/version",
    "/api/server/media-types",
    "/api/server-info/media-types",
    "/api/server/features",
    "/api/server/config",
    "/api/server/theme",
}
PUBLIC_POST_PATHS = {
    "/api/auth/login",
}

_LOGIN_FAIL_LOCK = threading.Lock()
_LOGIN_FAILS: dict[str, deque] = defaultdict(deque)
LOGIN_WINDOW_SEC = 300
LOGIN_MAX_FAILS = 10


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    return "scrypt$16384$8$1$" + base64.b64encode(salt).decode("ascii") + "$" + base64.b64encode(dk).decode("ascii")


def verify_password(password: str, stored: str) -> bool:
    if not stored or not stored.startswith("scrypt$"):
        return False
    try:
        _, n_s, r_s, p_s, salt_b64, dk_b64 = stored.split("$", 5)
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
        actual = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=int(n_s), r=int(r_s), p=int(p_s), dklen=len(expected))
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def load_config(path: str = CONFIG_PATH) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


CFG: dict = {}
log = logging.getLogger("immich-shim")


def init_runtime(cfg_path: str = CONFIG_PATH) -> None:
    global CFG
    CFG = load_config(cfg_path)
    Path(CFG["state_db"]).parent.mkdir(parents=True, exist_ok=True)
    Path(CFG["log_file"]).parent.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        handlers=[
            logging.FileHandler(CFG["log_file"], encoding="utf-8"),
            logging.StreamHandler(),
        ],
    )
    open_db().close()


def open_db() -> sqlite3.Connection:
    conn = sqlite3.connect(CFG["state_db"], timeout=15.0)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=10000")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS uploaded_assets (
            asset_id TEXT PRIMARY KEY,
            device_id TEXT NOT NULL,
            device_asset_id TEXT NOT NULL,
            checksum_hex TEXT,
            checksum_b64 TEXT,
            filename TEXT NOT NULL,
            rel_path TEXT NOT NULL,
            size INTEGER NOT NULL,
            created_at_iso TEXT,
            uploaded_at INTEGER NOT NULL,
            asset_type TEXT NOT NULL DEFAULT 'IMAGE',
            duration_ms INTEGER NOT NULL DEFAULT 0,
            visibility TEXT NOT NULL DEFAULT 'timeline',
            live_photo_video_id TEXT,
            is_favorite INTEGER NOT NULL DEFAULT 0
        )
        """
    )
    existing_cols = {r[1] for r in conn.execute("PRAGMA table_info(uploaded_assets)").fetchall()}
    for col, ddl in [
        ("asset_type", "TEXT NOT NULL DEFAULT 'IMAGE'"),
        ("duration_ms", "INTEGER NOT NULL DEFAULT 0"),
        ("visibility", "TEXT NOT NULL DEFAULT 'timeline'"),
        ("live_photo_video_id", "TEXT"),
        ("is_favorite", "INTEGER NOT NULL DEFAULT 0"),
    ]:
        if col not in existing_cols:
            conn.execute(f"ALTER TABLE uploaded_assets ADD COLUMN {col} {ddl}")
    ack_cols = {r[1] for r in conn.execute("PRAGMA table_info(sync_acks)").fetchall()}
    if ack_cols and "session_id" not in ack_cols:
        conn.execute("DROP TABLE sync_acks")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS sync_acks (
            session_id TEXT NOT NULL,
            ack_type TEXT NOT NULL,
            ack_value TEXT NOT NULL,
            updated_at INTEGER NOT NULL,
            PRIMARY KEY (session_id, ack_type)
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            last_used_at INTEGER NOT NULL,
            user_agent TEXT
        )
        """
    )
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_dev_asset ON uploaded_assets(device_id, device_asset_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_checksum_b64 ON uploaded_assets(checksum_b64)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_checksum_hex ON uploaded_assets(checksum_hex)")
    conn.commit()
    return conn


def _parse_iso_dt(val: str | None) -> datetime:
    if not val:
        return datetime.now(timezone.utc)
    s = val.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return datetime.now(timezone.utc)


def _fmt_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _safe_filename(name: str, fallback_ext: str = ".bin") -> str:
    base = os.path.basename(name or "").strip()
    base = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", base)
    if not base or base in (".", ".."):
        base = f"upload_{int(time.time())}{fallback_ext}"
    return base


def _parse_multipart_streaming(rfile, content_length: int, boundary: bytes, tmp_dir: Path):
    """Stream multipart/form-data without buffering file payloads in RAM."""
    tmp_dir.mkdir(parents=True, exist_ok=True)
    fields: dict[str, str] = {}
    files: dict[str, dict] = {}

    delim = b"--" + boundary
    crlf_delim = b"\r\n--" + boundary
    remaining = content_length
    buf = b""
    eof = False

    def read_more(min_bytes: int = 262144):
        nonlocal buf, remaining, eof
        if eof:
            return
        if remaining <= 0:
            eof = True
            return
        chunk = rfile.read(min(min_bytes, remaining))
        if not chunk:
            eof = True
            return
        remaining -= len(chunk)
        buf += chunk

    while len(buf) < len(delim) + 4 and not eof:
        read_more()
    idx = buf.find(delim)
    if idx < 0:
        raise ValueError("multipart start boundary not found")
    buf = buf[idx + len(delim):]

    while True:
        while len(buf) < 4 and not eof:
            read_more()
        if buf.startswith(b"--"):
            break
        if buf.startswith(b"\r\n"):
            buf = buf[2:]
        elif buf.startswith(b"\n"):
            buf = buf[1:]
        else:
            break

        while b"\r\n\r\n" not in buf and not eof:
            read_more()
        h_end = buf.find(b"\r\n\r\n")
        if h_end < 0:
            break
        raw_headers = buf[:h_end].decode("utf-8", errors="replace")
        buf = buf[h_end + 4:]

        disp = ""
        ctype = ""
        for line in raw_headers.split("\r\n"):
            k, _, v = line.partition(":")
            kl = k.strip().lower()
            if kl == "content-disposition":
                disp = v.strip()
            elif kl == "content-type":
                ctype = v.strip()

        m_name = re.search(r'name="([^"]+)"', disp)
        m_file = re.search(r'filename="([^"]*)"', disp)
        field_name = m_name.group(1) if m_name else ""
        filename = m_file.group(1) if m_file else None

        is_file = (filename is not None) or (field_name == "assetData")
        if is_file:
            tmp_path = tmp_dir / f"{uuid.uuid4().hex}.part"
            sha1 = hashlib.sha1()
            fsize = 0
            f = open(tmp_path, "wb")
            try:
                guard = len(crlf_delim) + 4
                while True:
                    pos = buf.find(crlf_delim)
                    if pos >= 0:
                        if pos > 0:
                            data = buf[:pos]
                            f.write(data)
                            sha1.update(data)
                            fsize += len(data)
                        buf = buf[pos + len(crlf_delim):]
                        break
                    if eof:
                        if buf:
                            f.write(buf)
                            sha1.update(buf)
                            fsize += len(buf)
                            buf = b""
                        break
                    if len(buf) > guard:
                        flush_n = len(buf) - guard
                        data = buf[:flush_n]
                        f.write(data)
                        sha1.update(data)
                        fsize += len(data)
                        buf = buf[flush_n:]
                    read_more()
            finally:
                f.close()
            digest = sha1.digest()
            files[field_name or "assetData"] = {
                "filename": filename or "",
                "tmp_path": tmp_path,
                "size": fsize,
                "sha1_hex": digest.hex(),
                "sha1_b64": base64.b64encode(digest).decode("ascii"),
                "content_type": ctype,
            }
        else:
            val_chunks = []
            guard = len(crlf_delim) + 4
            while True:
                pos = buf.find(crlf_delim)
                if pos >= 0:
                    val_chunks.append(buf[:pos])
                    buf = buf[pos + len(crlf_delim):]
                    break
                if eof:
                    val_chunks.append(buf)
                    buf = b""
                    break
                if len(buf) > guard:
                    flush_n = len(buf) - guard
                    val_chunks.append(buf[:flush_n])
                    buf = buf[flush_n:]
                read_more()
            if field_name:
                fields[field_name] = b"".join(val_chunks).decode("utf-8", errors="replace")

    return fields, files


def _user_obj() -> dict:
    now_iso = _fmt_iso(datetime.now(timezone.utc))
    return {
        "id": USER_ID,
        "clusterGroupId": CLUSTER_GROUP_ID,
        "email": CFG.get("user_email", "user@example.local"),
        "name": CFG.get("user_name", "user"),
        "profileImagePath": "",
        "avatarColor": "primary",
        "profileChangedAt": now_iso,
        "isAdmin": True,
        "shouldChangePassword": False,
        "deletedAt": None,
        "oauthId": "",
        "storageLabel": "iOS",
        "createdAt": now_iso,
        "updatedAt": now_iso,
        "quotaSizeInBytes": None,
        "quotaUsageInBytes": 0,
        "status": "active",
        "license": None,
    }


def _user_preferences_obj() -> dict:
    return {
        "albums": {"defaultAssetOrder": "desc"},
        "folders": {"enabled": False, "sidebarWeb": False},
        "memories": {"enabled": False, "duration": 5, "sidebarWeb": False},
        "people": {"enabled": False, "sidebarWeb": False, "minimumFaces": 3, "updateStrategy": "self"},
        "ratings": {"enabled": False},
        "sharedLinks": {"enabled": False, "sidebarWeb": False},
        "tags": {"enabled": False, "sidebarWeb": False},
        "emailNotifications": {"enabled": False, "albumInvite": False, "albumUpdate": False},
        "appriseNotifications": {
            "enabled": False,
            "albumInvite": False,
            "albumUpdate": False,
            "urls": [],
            "useServerConfig": False,
            "tag": "",
        },
        "download": {"archiveSize": 4294967296, "includeEmbeddedVideos": False},
        "purchase": {"showSupportBadge": False, "hideBuyButtonUntil": ""},
        "cast": {"gCastEnabled": False},
        "recentlyAdded": {"sidebarWeb": False},
    }


def _detect_version() -> dict:
    v = CFG.get("server_version")
    if isinstance(v, dict):
        return {
            "major": int(v.get("major", 4)),
            "minor": int(v.get("minor", 0)),
            "patch": int(v.get("patch", 1)),
            "prerelease": v.get("prerelease", None),
            "featureLevel": int(v.get("featureLevel", 1)),
        }
    return {"major": 4, "minor": 0, "patch": 1, "prerelease": None, "featureLevel": 1}


def _norm_api_path(raw_path: str) -> str:
    path = urllib.parse.urlsplit(raw_path).path
    if path == "/.well-known/immich":
        return path
    if not path.startswith("/api/"):
        return "/api" + (path if path.startswith("/") else "/" + path)
    return path


class ImmichShimHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _client_ip(self) -> str:
        xff = self.headers.get("X-Real-IP") or self.headers.get("X-Forwarded-For") or ""
        if xff:
            return xff.split(",")[0].strip()
        return self.client_address[0] if self.client_address else "unknown"

    def _extract_token(self) -> str | None:
        auth = (self.headers.get("Authorization") or "").strip()
        if auth.lower().startswith("bearer "):
            tok = auth[7:].strip()
            if tok:
                return tok
        api_key = (self.headers.get("x-api-key") or "").strip()
        if api_key:
            return api_key
        cookie = self.headers.get("Cookie") or ""
        for part in cookie.split(";"):
            k, _, v = part.strip().partition("=")
            if k == "immich_access_token" and v:
                return v.strip()
        return None

    def _verify_session(self) -> str | None:
        tok = self._extract_token()
        if not tok:
            return None
        th = hash_token(tok)
        conn = open_db()
        try:
            row = conn.execute("SELECT user_id FROM sessions WHERE token_hash = ?", (th,)).fetchone()
            if not row:
                return None
            conn.execute("UPDATE sessions SET last_used_at = ? WHERE token_hash = ?", (int(time.time()), th))
            conn.commit()
            return th
        finally:
            conn.close()

    def _require_auth(self, method: str, path: str) -> str | None:
        th = self._verify_session()
        if not th:
            self._log_req(method, path, 401, "unauthorized")
            self._send_json({"message": "Unauthorized", "statusCode": 401}, status=HTTPStatus.UNAUTHORIZED)
            return None
        self._session_id = th
        return th

    def _check_rate_limit(self, ip: str) -> bool:
        now = time.time()
        with _LOGIN_FAIL_LOCK:
            q = _LOGIN_FAILS[ip]
            while q and now - q[0] > LOGIN_WINDOW_SEC:
                q.popleft()
            return len(q) >= LOGIN_MAX_FAILS

    def _record_login_fail(self, ip: str) -> None:
        with _LOGIN_FAIL_LOCK:
            _LOGIN_FAILS[ip].append(time.time())

    def _send_json(self, obj, status=HTTPStatus.OK, extra_headers=None):
        payload = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(payload)

    def _send_empty(self, status=HTTPStatus.NO_CONTENT):
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _send_file(self, fpath: Path):
        if not fpath.is_file():
            return self._send_json({"message": "Asset file not found"}, status=HTTPStatus.NOT_FOUND)
        ctype, _ = mimetypes.guess_type(str(fpath))
        ctype = ctype or "application/octet-stream"
        size = fpath.stat().st_size
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(size))
        self.end_headers()
        with open(fpath, "rb") as f:
            while True:
                chunk = f.read(262144)
                if not chunk:
                    break
                self.wfile.write(chunk)

    def _read_json(self):
        clen = int(self.headers.get("Content-Length", "0") or "0")
        if clen <= 0 or clen > 4 * 1024 * 1024:
            return {}
        raw = self.rfile.read(clen)
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return {}

    def _log_req(self, method: str, path: str, status: int, extra: str = ""):
        ua = self.headers.get("User-Agent", "-")
        log.info("%s %s -> %d | ip=%s UA=%s %s", method, path, status, self._client_ip(), ua, extra)

    def do_GET(self):
        path = _norm_api_path(self.path)
        if path.startswith("/api/socket.io"):
            return self._send_empty(HTTPStatus.NOT_FOUND)

        if path not in PUBLIC_GET_PATHS:
            if not self._require_auth("GET", path):
                return

        if path == "/.well-known/immich":
            self._log_req("GET", path, 200)
            return self._send_json({"api": {"endpoint": "/api"}})
        if path in ("/api/server/ping", "/api/server-info/ping"):
            self._log_req("GET", path, 200)
            return self._send_json({"res": "pong"})
        if path in ("/api/server/version", "/api/server-info/version"):
            ver = _detect_version()
            self._log_req("GET", path, 200, f"ver={ver}")
            return self._send_json(ver)
        if path == "/api/server/features":
            self._log_req("GET", path, 200)
            return self._send_json({
                "smartSearch": False,
                "duplicateDetection": False,
                "configFile": False,
                "facialRecognition": False,
                "map": False,
                "trash": False,
                "reverseGeocoding": False,
                "importFaces": False,
                "oauth": False,
                "oauthAutoLaunch": False,
                "passwordLogin": True,
                "sidecar": False,
                "search": False,
                "email": False,
                "ocr": False,
                "realtimeTranscoding": False,
            })
        if path == "/api/server/config":
            self._log_req("GET", path, 200)
            return self._send_json({
                "oauthButtonText": "",
                "oauthAccountManagementUrl": "",
                "loginPageMessage": CFG.get("login_page_message", "Immich Upload Receiver"),
                "trashDays": 7,
                "userDeleteDelay": 7,
                "isInitialized": True,
                "isOnboarded": True,
                "externalDomain": "",
                "publicUsers": False,
                "mapDarkStyleUrl": "",
                "mapLightStyleUrl": "",
                "maintenanceMode": False,
                "minFaces": 3,
            })
        if path == "/api/server/about":
            ver = _detect_version()
            vstr = f"v{ver['major']}.{ver['minor']}.{ver['patch']}"
            self._log_req("GET", path, 200)
            return self._send_json({"version": vstr, "versionUrl": "", "licensed": False})
        if path == "/api/server/storage":
            du = shutil.disk_usage(CFG["upload_root"])
            self._log_req("GET", path, 200)
            return self._send_json({
                "diskSize": f"{du.total / (1024**3):.1f} GiB",
                "diskUse": f"{du.used / (1024**3):.1f} GiB",
                "diskAvailable": f"{du.free / (1024**3):.1f} GiB",
                "diskSizeRaw": du.total,
                "diskUseRaw": du.used,
                "diskAvailableRaw": du.free,
                "diskUsagePercentage": round((du.used / du.total) * 100, 1) if du.total else 0,
            })
        if path == "/api/server/media-types":
            self._log_req("GET", path, 200)
            return self._send_json({
                "video": VIDEO_EXTS,
                "image": IMAGE_EXTS,
                "sidecar": SIDECAR_EXTS,
            })
        if path == "/api/server/theme":
            self._log_req("GET", path, 200)
            return self._send_json({"customCss": ""})
        if path == "/api/users/me":
            self._log_req("GET", path, 200)
            return self._send_json(_user_obj())
        if path == "/api/users":
            self._log_req("GET", path, 200)
            return self._send_json([_user_obj()])
        if path == "/api/users/me/preferences":
            self._log_req("GET", path, 200)
            return self._send_json(_user_preferences_obj())
        if path == "/api/albums":
            self._log_req("GET", path, 200)
            return self._send_json([])
        if path == "/api/timeline/buckets":
            self._log_req("GET", path, 200)
            return self._send_json([])
        if path.startswith("/api/assets/device/"):
            dev_id = urllib.parse.unquote(path[len("/api/assets/device/"):])
            conn = open_db()
            try:
                rows = conn.execute(
                    "SELECT device_asset_id FROM uploaded_assets WHERE device_id = ?",
                    (dev_id,),
                ).fetchall()
            finally:
                conn.close()
            ids = [r[0] for r in rows]
            self._log_req("GET", path, 200, f"count={len(ids)}")
            return self._send_json(ids)

        m_asset = re.match(r"^/api/assets/([0-9a-fA-F-]{36})/(original|thumbnail|video/playback)$", path)
        if m_asset:
            aid, kind = m_asset.group(1), m_asset.group(2)
            conn = open_db()
            try:
                row = conn.execute("SELECT rel_path, asset_type FROM uploaded_assets WHERE asset_id = ?", (aid,)).fetchone()
            finally:
                conn.close()
            if not row:
                self._log_req("GET", path, 404)
                return self._send_json({"message": "Asset not found"}, status=HTTPStatus.NOT_FOUND)
            fpath = Path(CFG["upload_root"]).resolve() / row[0]
            if kind == "thumbnail" and row[1] == "VIDEO":
                self._log_req("GET", path, 404, "no_video_thumb")
                return self._send_json({"message": "No video thumbnail"}, status=HTTPStatus.NOT_FOUND)
            self._log_req("GET", path, 200, f"file={row[0]}")
            return self._send_file(fpath)

        if path == "/api/sync/ack":
            conn = open_db()
            try:
                rows = conn.execute("SELECT ack_type, ack_value FROM sync_acks WHERE session_id = ?", (self._session_id,)).fetchall()
            finally:
                conn.close()
            acks = [{"type": r[0], "ack": r[1]} for r in rows]
            self._log_req("GET", path, 200, f"acks={len(acks)}")
            return self._send_json(acks)

        self._log_req("GET", self.path, 200, "[FALLBACK_STUB]")
        return self._send_json({})

    def do_POST(self):
        path = _norm_api_path(self.path)

        if path == "/api/auth/login":
            ip = self._client_ip()
            body = self._read_json()
            if self._check_rate_limit(ip):
                self._log_req("POST", path, 429, "rate_limited")
                return self._send_json({"message": "Too many failed login attempts"}, status=HTTPStatus.TOO_MANY_REQUESTS)
            email = str(body.get("email") or "").strip().lower()
            password = str(body.get("password") or "")
            expected_email = str(CFG.get("user_email") or "").strip().lower()
            stored_hash = str(CFG.get("password_hash") or "")
            if not stored_hash or not expected_email or email != expected_email or not verify_password(password, stored_hash):
                self._record_login_fail(ip)
                self._log_req("POST", path, 401, f"invalid_login email={email}")
                return self._send_json({"message": "Incorrect email or password", "statusCode": 401}, status=HTTPStatus.UNAUTHORIZED)

            raw_token = secrets.token_urlsafe(32)
            th = hash_token(raw_token)
            now_ts = int(time.time())
            conn = open_db()
            try:
                conn.execute(
                    "INSERT INTO sessions(token_hash, user_id, created_at, last_used_at, user_agent) VALUES (?, ?, ?, ?, ?)",
                    (th, USER_ID, now_ts, now_ts, self.headers.get("User-Agent", "-")),
                )
                conn.commit()
            finally:
                conn.close()
            self._log_req("POST", path, 201, f"login_ok email={email}")
            return self._send_json({
                "accessToken": raw_token,
                "userId": USER_ID,
                "userEmail": CFG.get("user_email"),
                "name": CFG.get("user_name", "user"),
                "profileImagePath": "",
                "isAdmin": True,
                "shouldChangePassword": False,
                "isOnboarded": True,
            }, status=HTTPStatus.CREATED, extra_headers={
                "Set-Cookie": f"immich_access_token={raw_token}; Path=/; HttpOnly; SameSite=Lax"
            })

        token_hash = self._require_auth("POST", path)
        if not token_hash:
            # Drain small non-upload bodies so keep-alive stays clean
            if path != "/api/assets":
                _ = self._read_json()
            return

        if path == "/api/auth/validateToken":
            self._log_req("POST", path, 200)
            return self._send_json({"authStatus": True})

        if path == "/api/auth/logout":
            conn = open_db()
            try:
                conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
                conn.commit()
            finally:
                conn.close()
            self._log_req("POST", path, 200, "session_revoked")
            return self._send_json({"successful": True, "redirectUri": "/auth/login"})

        if path == "/api/assets/bulk-upload-check":
            body = self._read_json()
            assets = body.get("assets") or []
            results = []
            conn = open_db()
            try:
                for a in assets:
                    cid = str(a.get("id") or "")
                    csum = str(a.get("checksum") or "")
                    row = None
                    if csum:
                        row = conn.execute(
                            "SELECT asset_id FROM uploaded_assets WHERE checksum_b64 = ? OR checksum_hex = ? LIMIT 1",
                            (csum, csum.lower()),
                        ).fetchone()
                    if not row and cid:
                        row = conn.execute(
                            "SELECT asset_id FROM uploaded_assets WHERE device_asset_id = ? LIMIT 1",
                            (cid,),
                        ).fetchone()
                    if row:
                        results.append({"id": cid, "action": "reject", "reason": "duplicate", "assetId": row[0]})
                    else:
                        results.append({"id": cid, "action": "accept"})
            finally:
                conn.close()
            self._log_req("POST", path, 200, f"checked={len(assets)} accept={sum(1 for r in results if r['action']=='accept')}")
            return self._send_json({"results": results})

        if path == "/api/assets/exist":
            body = self._read_json()
            dev_id = str(body.get("deviceId") or "")
            dev_ids = body.get("deviceAssetIds") or []
            existing = []
            if dev_ids:
                conn = open_db()
                try:
                    for did in dev_ids:
                        row = conn.execute(
                            "SELECT 1 FROM uploaded_assets WHERE device_id = ? AND device_asset_id = ? LIMIT 1",
                            (dev_id, str(did)),
                        ).fetchone()
                        if row:
                            existing.append(did)
                finally:
                    conn.close()
            self._log_req("POST", path, 200, f"asked={len(dev_ids)} existing={len(existing)}")
            return self._send_json({"existingIds": existing})

        if path == "/api/assets":
            return self._handle_upload()

        if path == "/api/sync/stream":
            return self._handle_sync_stream()

        if path == "/api/sync/ack":
            body = self._read_json()
            acks = body.get("acks") or []
            now_ts = int(time.time())
            if acks:
                conn = open_db()
                try:
                    for ack_val in acks:
                        s = str(ack_val)
                        ack_type = s.split("|", 1)[0]
                        if ack_type:
                            conn.execute(
                                "INSERT INTO sync_acks(session_id, ack_type, ack_value, updated_at) VALUES (?, ?, ?, ?) "
                                "ON CONFLICT(session_id, ack_type) DO UPDATE SET ack_value=excluded.ack_value, updated_at=excluded.updated_at",
                                (self._session_id, ack_type, s, now_ts),
                            )
                    conn.commit()
                finally:
                    conn.close()
            self._log_req("POST", path, 204, f"saved={len(acks)}")
            return self._send_empty(HTTPStatus.NO_CONTENT)

        body = self._read_json()
        self._log_req("POST", self.path, 200, f"[FALLBACK_STUB] keys={list(body.keys())[:8]}")
        return self._send_json({})

    def do_PUT(self):
        path = _norm_api_path(self.path)
        _ = self._read_json()
        if not self._require_auth("PUT", path):
            return
        self._log_req("PUT", self.path, 200, "[FALLBACK_STUB]")
        return self._send_json({})

    def do_DELETE(self):
        path = _norm_api_path(self.path)
        body = self._read_json()
        if not self._require_auth("DELETE", path):
            return
        if path == "/api/sync/ack":
            types = body.get("types")
            conn = open_db()
            try:
                if types:
                    placeholders = ",".join("?" for _ in types)
                    conn.execute(
                        f"DELETE FROM sync_acks WHERE session_id = ? AND ack_type IN ({placeholders})",
                        [self._session_id, *list(types)],
                    )
                else:
                    conn.execute("DELETE FROM sync_acks WHERE session_id = ?", (self._session_id,))
                conn.commit()
            finally:
                conn.close()
            self._log_req("DELETE", path, 204, f"types={types}")
            return self._send_empty(HTTPStatus.NO_CONTENT)
        self._log_req("DELETE", path, 204)
        return self._send_empty(HTTPStatus.NO_CONTENT)

    def _handle_sync_stream(self):
        body = self._read_json()
        req_types = set(body.get("types") or [])
        reset = bool(body.get("reset"))
        now_iso = _fmt_iso(datetime.now(timezone.utc))

        conn = open_db()
        try:
            sid = getattr(self, "_session_id", "")
            if reset:
                conn.execute("DELETE FROM sync_acks WHERE session_id = ?", (sid,))
                conn.commit()
            acked = dict(conn.execute("SELECT ack_type, ack_value FROM sync_acks WHERE session_id = ?", (sid,)).fetchall())
            asset_rows = []
            if "AssetsV2" in req_types:
                last_asset_ack = acked.get("AssetV2", "")
                last_ts = 0
                if last_asset_ack.startswith("AssetV2|"):
                    parts = last_asset_ack.split("|")
                    if len(parts) >= 2 and parts[1].isdigit():
                        last_ts = int(parts[1])
                asset_rows = conn.execute(
                    "SELECT asset_id, filename, checksum_b64, created_at_iso, uploaded_at, "
                    "asset_type, duration_ms, visibility, live_photo_video_id, is_favorite "
                    "FROM uploaded_assets WHERE uploaded_at > ? ORDER BY uploaded_at ASC, asset_id ASC",
                    (last_ts,),
                ).fetchall()
        finally:
            conn.close()

        lines = []
        base_user = {
            "id": USER_ID,
            "name": CFG.get("user_name", "user"),
            "email": CFG.get("user_email", "user@example.local"),
            "avatarColor": "primary",
            "deletedAt": None,
            "hasProfileImage": False,
            "profileChangedAt": now_iso,
        }
        if "AuthUsersV2" in req_types and "AuthUserV2" not in acked:
            lines.append({
                "type": "AuthUserV2",
                "data": {
                    **base_user,
                    "isAdmin": True,
                    "pinCode": None,
                    "oauthId": "",
                    "storageLabel": "iOS",
                    "quotaSizeInBytes": None,
                    "quotaUsageInBytes": 0,
                },
                "ack": f"AuthUserV2|{USER_ID}|",
            })
        elif "AuthUsersV1" in req_types and "AuthUserV1" not in acked:
            lines.append({
                "type": "AuthUserV1",
                "data": {
                    **base_user,
                    "isAdmin": True,
                    "pinCode": None,
                    "oauthId": "",
                    "storageLabel": "iOS",
                    "quotaSizeInBytes": None,
                    "quotaUsageInBytes": 0,
                },
                "ack": f"AuthUserV1|{USER_ID}|",
            })
        if "UsersV1" in req_types and "UserV1" not in acked:
            lines.append({
                "type": "UserV1",
                "data": base_user,
                "ack": f"UserV1|{USER_ID}|",
            })

        for r in asset_rows:
            aid, fname, csum_b64, c_iso, up_at, atype, dur_ms, vis, lpv_id, is_fav = r
            dt_iso = _fmt_iso(_parse_iso_dt(c_iso))
            up_iso = _fmt_iso(datetime.fromtimestamp(up_at, tz=timezone.utc))
            lines.append({
                "type": "AssetV2",
                "data": {
                    "id": aid,
                    "ownerId": USER_ID,
                    "originalFileName": fname,
                    "thumbhash": None,
                    "checksum": csum_b64 or "",
                    "fileCreatedAt": dt_iso,
                    "fileModifiedAt": dt_iso,
                    "createdAt": up_iso,
                    "localDateTime": dt_iso,
                    "duration": int(dur_ms or 0) if atype == "VIDEO" else None,
                    "type": atype or "IMAGE",
                    "deletedAt": None,
                    "isFavorite": bool(is_fav),
                    "visibility": vis or "timeline",
                    "livePhotoVideoId": lpv_id,
                    "stackId": None,
                    "libraryId": None,
                    "width": None,
                    "height": None,
                    "isEdited": False,
                },
                "ack": f"AssetV2|{up_at}|{aid}",
            })

        lines.append({
            "type": "SyncCompleteV1",
            "data": {},
            "ack": "SyncCompleteV1|1|",
        })
        payload = ("".join(json.dumps(x, separators=(",", ":")) + "\n" for x in lines)).encode("utf-8")
        self._log_req("POST", "/api/sync/stream", 200, f"reset={reset} emitted={len(lines)} assets={len(asset_rows)}")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/jsonlines+json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _handle_upload(self):
        ctype = self.headers.get("Content-Type", "")
        clen = int(self.headers.get("Content-Length", "0") or "0")
        m = re.search(r'boundary=([^;\s]+)', ctype)
        if not m or clen <= 0:
            self._log_req("POST", "/api/assets", 400, f"bad_multipart clen={clen}")
            return self._send_json({"message": "invalid multipart"}, status=HTTPStatus.BAD_REQUEST)
        boundary = m.group(1).strip('"').encode("ascii")
        upload_root = Path(CFG["upload_root"]).resolve()
        tmp_dir = upload_root / ".uploading"
        try:
            fields, files = _parse_multipart_streaming(self.rfile, clen, boundary, tmp_dir)
        except Exception as e:
            self._log_req("POST", "/api/assets", 400, f"parse_err={e}")
            return self._send_json({"message": str(e)}, status=HTTPStatus.BAD_REQUEST)

        finfo = files.get("assetData") or (next(iter(files.values())) if files else None)
        if not finfo:
            self._log_req("POST", "/api/assets", 400, "missing assetData")
            return self._send_json({"message": "missing assetData"}, status=HTTPStatus.BAD_REQUEST)

        tmp_path: Path = finfo["tmp_path"]
        dev_id = fields.get("deviceId") or "ios"
        dev_asset_id = fields.get("deviceAssetId") or finfo["sha1_hex"]
        created_iso = fields.get("fileCreatedAt") or fields.get("fileModifiedAt") or ""
        dt = _parse_iso_dt(created_iso)
        fname = _safe_filename(finfo["filename"] or fields.get("filename") or f"{dev_asset_id}.bin")
        ext = Path(fname).suffix.lower()
        asset_type = "VIDEO" if ext in VIDEO_EXT_SET else "IMAGE"
        try:
            duration_ms = max(0, int(float(fields.get("duration") or "0")))
        except ValueError:
            duration_ms = 0
        visibility = fields.get("visibility") or "timeline"
        if visibility not in ("timeline", "hidden", "archive", "locked"):
            visibility = "timeline"
        live_photo_video_id = fields.get("livePhotoVideoId") or None
        is_favorite = 1 if str(fields.get("isFavorite") or "").lower() == "true" else 0
        hdr_csum = (self.headers.get("x-immich-checksum") or "").strip()

        conn = open_db()
        try:
            dup = conn.execute(
                "SELECT asset_id FROM uploaded_assets WHERE checksum_hex = ? OR checksum_b64 = ? "
                "OR (device_id = ? AND device_asset_id = ?) LIMIT 1",
                (finfo["sha1_hex"], hdr_csum or finfo["sha1_b64"], dev_id, dev_asset_id),
            ).fetchone()
            if dup:
                tmp_path.unlink(missing_ok=True)
                self._log_req("POST", "/api/assets", 200, f"DUPLICATE {fname} size={finfo['size']}")
                return self._send_json({"id": dup[0], "status": "duplicate"}, status=HTTPStatus.OK)

            sub_dir = upload_root / f"{dt.year:04d}" / f"{dt.month:02d}"
            sub_dir.mkdir(parents=True, exist_ok=True)
            dst = sub_dir / fname
            if dst.exists():
                dst = sub_dir / f"{dst.stem}_{finfo['sha1_hex'][:8]}{dst.suffix}"

            shutil.move(str(tmp_path), str(dst))
            try:
                ts = dt.timestamp()
                os.utime(dst, (ts, ts))
            except OSError:
                pass

            asset_id = str(uuid.uuid4())
            rel_path = dst.relative_to(upload_root).as_posix()
            conn.execute(
                """
                INSERT INTO uploaded_assets(
                    asset_id, device_id, device_asset_id, checksum_hex, checksum_b64,
                    filename, rel_path, size, created_at_iso, uploaded_at,
                    asset_type, duration_ms, visibility, live_photo_video_id, is_favorite
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    asset_id, dev_id, dev_asset_id, finfo["sha1_hex"], finfo["sha1_b64"],
                    dst.name, rel_path, finfo["size"], _fmt_iso(dt), int(time.time()),
                    asset_type, duration_ms, visibility, live_photo_video_id, is_favorite,
                ),
            )
            conn.commit()
            self._log_req("POST", "/api/assets", 201, f"SAVED {rel_path} ({finfo['size']} B, {asset_type}, vis={visibility})")
            return self._send_json({"id": asset_id, "status": "created"}, status=HTTPStatus.CREATED)
        except Exception as e:
            tmp_path.unlink(missing_ok=True)
            self._log_req("POST", "/api/assets", 500, f"save_err={e}")
            return self._send_json({"message": str(e)}, status=HTTPStatus.INTERNAL_SERVER_ERROR)
        finally:
            conn.close()


def cli_set_password(cfg_path: str) -> None:
    p = Path(cfg_path)
    cfg = json.loads(p.read_text(encoding="utf-8"))
    pw1 = getpass.getpass("New password: ")
    if len(pw1) < 8:
        print("Error: password must be at least 8 characters.", file=sys.stderr)
        sys.exit(1)
    pw2 = getpass.getpass("Confirm password: ")
    if pw1 != pw2:
        print("Error: passwords do not match.", file=sys.stderr)
        sys.exit(1)
    cfg["password_hash"] = hash_password(pw1)
    p.write_text(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.chmod(p, 0o600)
    print(f"Password hash updated in {cfg_path}. Restart immich-upload-shim.service to apply.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Minimal Immich v4 upload receiver")
    parser.add_argument("--config", default=CONFIG_PATH, help="Path to config.json")
    parser.add_argument("--set-password", action="store_true", help="Interactively set scrypt password hash in config.json")
    args = parser.parse_args()

    if args.set_password:
        cli_set_password(args.config)
        return

    init_runtime(args.config)
    host = CFG.get("listen_host", "0.0.0.0")
    port = int(CFG.get("listen_port", 2283))
    if not CFG.get("password_hash"):
        log.warning("password_hash is NOT configured in %s; all logins will be rejected until --set-password is run!", args.config)
    log.info("Starting Immich upload shim on %s:%d -> %s", host, port, CFG["upload_root"])
    httpd = ThreadingHTTPServer((host, port), ImmichShimHandler)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
