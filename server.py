import base64
import gzip
import hashlib
import hmac
import http.server
import json
import mimetypes
import os
import pathlib
import re
import secrets
import socketserver
import sqlite3
import threading
import time
import urllib.parse

APP_DIR = pathlib.Path(__file__).resolve().parent
DATA_DIR = pathlib.Path(os.environ.get("DATA_DIR", "/app/data")).resolve()
ASSETS_DATA_DIR = DATA_DIR / "assets"
MEDIA_CACHE_DIR = DATA_DIR / "_media_cache"
DB_PATH = DATA_DIR / "camduong.sqlite"
SECRET_PATH = DATA_DIR / ".session_secret"
PORT = int(os.environ.get("PORT", "8080"))

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
MID_RE = re.compile(r"^[0-9a-f]{24}$")
MEDIA_BIN_RE = re.compile(r"^api/media-bin/([0-9a-f]{24})$")
DATA_URL_HDR_RE = re.compile(r"^data:([a-z0-9.+-]+/[a-z0-9.+-]+);base64,", re.I)
_MEDIA_CACHE_LOCK = threading.Lock()
_MEDIA_REFS_MEM = {}
_MAP_CACHE_LOCK = threading.Lock()
_MAP_CACHE = None  # tuple (ver_id, raw_bytes, gz_bytes)
COOKIE_NAME = "cd_sess"
SESSION_TTL_SEC = 7 * 24 * 3600
MAX_JSON_BODY = 32 * 1024 * 1024
_MEM_SECRET = secrets.token_bytes(32)

MIME_MAP = {
    ".html": "text/html; charset=utf-8",
    ".htm": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".webm": "video/webm",
    ".mp4": "video/mp4",
    ".mp3": "audio/mpeg",
    ".glb": "model/gltf-binary",
    ".webp": "image/webp",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".svg": "image/svg+xml",
    ".woff2": "font/woff2",
    ".woff": "font/woff",
}
_GZIP_EXTS = {".html", ".htm", ".js", ".css", ".json", ".svg", ".txt", ".xml"}
_GZIP_CACHE = {}
_GZIP_LOCK = threading.Lock()


def scrypt_hash(password: str, salt_hex: str) -> str:
    """Match Node crypto.scryptSync(pass, saltHex, 32) behavior (salt is UTF-8 hex string)."""
    return hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt_hex.encode("utf-8"),
        n=16384,
        r=8,
        p=1,
        dklen=32,
    ).hex()


def get_session_secret() -> bytes:
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        if SECRET_PATH.is_file():
            raw = SECRET_PATH.read_bytes()
            if len(raw) >= 32:
                return raw[:32]
        sec = secrets.token_bytes(32)
        SECRET_PATH.write_bytes(sec)
        try:
            os.chmod(SECRET_PATH, 0o600)
        except OSError:
            pass
        return sec
    except OSError:
        return _MEM_SECRET


def get_db() -> sqlite3.Connection:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(DB_PATH), timeout=10.0)
    con.execute("PRAGMA foreign_keys = ON")
    con.execute("PRAGMA busy_timeout = 5000")
    return con


def init_storage():
    """Safely ensure camduong.sqlite tables exist without overwriting existing VibeHost /app/data."""
    try:
        con = get_db()
        try:
            con.executescript(
                """
                CREATE TABLE IF NOT EXISTS login (
                    id INTEGER PRIMARY KEY CHECK(id=1),
                    name TEXT NOT NULL,
                    salt TEXT NOT NULL,
                    dk TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS versions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    body TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS chunks (
                    h TEXT PRIMARY KEY,
                    b BLOB NOT NULL,
                    ts INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS refs (
                    v INTEGER REFERENCES versions(id) ON DELETE CASCADE,
                    h TEXT REFERENCES chunks(h),
                    PRIMARY KEY(v, h)
                );
                """
            )
            cur = con.execute("SELECT COUNT(*) FROM login")
            if cur.fetchone()[0] == 0:
                salt_hex = os.urandom(32).hex()
                dk_hex = scrypt_hash("camduong2026", salt_hex)
                con.execute(
                    "INSERT INTO login(id, name, salt, dk) VALUES (1, ?, ?, ?)",
                    ("admin", salt_hex, dk_hex),
                )
            con.commit()
        finally:
            con.close()
    except Exception as exc:
        print(f"[VibeHost] init_storage deferred: {exc}")
    print(f"[VibeHost] APP={APP_DIR} DATA={DATA_DIR} DB={DB_PATH} exists={DB_PATH.is_file()}")


def make_cookie(username: str) -> str:
    payload = json.dumps({"u": username, "exp": int(time.time()) + SESSION_TTL_SEC}, separators=(",", ":")).encode("utf-8")
    b64 = base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")
    sig = hmac.new(get_session_secret(), b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{COOKIE_NAME}={b64}.{sig}; HttpOnly; SameSite=Lax; Path=/; Max-Age={SESSION_TTL_SEC}"


def clear_cookie() -> str:
    return f"{COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"


def parse_session(cookie_header: str):
    if not cookie_header:
        return None
    token = None
    for part in cookie_header.split(";"):
        k, _, v = part.strip().partition("=")
        if k == COOKIE_NAME:
            token = v
            break
    if not token or "." not in token:
        return None
    b64, sig = token.rsplit(".", 1)
    expected = hmac.new(get_session_secret(), b64.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        pad = "=" * (-len(b64) % 4)
        obj = json.loads(base64.urlsafe_b64decode(b64 + pad).decode("utf-8"))
        if obj.get("exp", 0) < int(time.time()):
            return None
        return obj.get("u")
    except Exception:
        return None


def collect_media_hashes(val, out_set: set):
    if isinstance(val, str):
        if val.startswith("cd-media:"):
            for h in val[9:].split(","):
                if HEX64_RE.match(h):
                    out_set.add(h)
    elif isinstance(val, list):
        for item in val:
            collect_media_hashes(item, out_set)
    elif isinstance(val, dict):
        for k, v in val.items():
            collect_media_hashes(k, out_set)
            collect_media_hashes(v, out_set)


def register_media_ref(cd_str: str) -> str:
    """Register cd-media:<hashes> -> short 24-hex opaque id for HTTP 206 streaming."""
    mid = hashlib.sha256(cd_str.encode("utf-8")).hexdigest()[:24]
    hashes_str = cd_str[9:]
    with _MEDIA_CACHE_LOCK:
        _MEDIA_REFS_MEM[mid] = hashes_str
        MEDIA_CACHE_DIR.mkdir(parents=True, exist_ok=True)
        ref_file = MEDIA_CACHE_DIR / f"{mid}.hashes"
        if not ref_file.is_file():
            tmp = ref_file.with_suffix(".hashes.tmp")
            tmp.write_text(hashes_str, encoding="utf-8")
            os.replace(tmp, ref_file)
    return f"api/media-bin/{mid}"


def resolve_media_ref(mid: str):
    if not MID_RE.match(mid):
        return None
    with _MEDIA_CACHE_LOCK:
        h_str = _MEDIA_REFS_MEM.get(mid)
    if h_str:
        return h_str
    ref_file = MEDIA_CACHE_DIR / f"{mid}.hashes"
    if ref_file.is_file():
        h_str = ref_file.read_text(encoding="utf-8").strip()
        with _MEDIA_CACHE_LOCK:
            _MEDIA_REFS_MEM[mid] = h_str
        return h_str
    return None


def rewrite_state_to_media_urls(val):
    if isinstance(val, str):
        if val.startswith("cd-media:"):
            return register_media_ref(val)
        return val
    if isinstance(val, list):
        return [rewrite_state_to_media_urls(x) for x in val]
    if isinstance(val, dict):
        return {rewrite_state_to_media_urls(k): rewrite_state_to_media_urls(v) for k, v in val.items()}
    return val


def restore_media_urls_to_cd(val):
    if isinstance(val, str):
        m = MEDIA_BIN_RE.match(val)
        if m:
            h_str = resolve_media_ref(m.group(1))
            if not h_str:
                raise ValueError("Tham chiếu tệp đa phương tiện không tồn tại.")
            return "cd-media:" + h_str
        return val
    if isinstance(val, list):
        return [restore_media_urls_to_cd(x) for x in val]
    if isinstance(val, dict):
        return {restore_media_urls_to_cd(k): restore_media_urls_to_cd(v) for k, v in val.items()}
    return val


def materialize_media_bin(mid: str):
    """Decode base64 SQLite chunks once into binary file on disk for instant HTTP 206 streaming."""
    h_str = resolve_media_ref(mid)
    if not h_str:
        return None, None
    MEDIA_CACHE_DIR.mkdir(parents=True, exist_ok=True)
    bin_path = MEDIA_CACHE_DIR / f"{mid}.bin"
    mime_path = MEDIA_CACHE_DIR / f"{mid}.mime"
    if bin_path.is_file() and mime_path.is_file():
        return bin_path, mime_path.read_text(encoding="utf-8").strip() or "application/octet-stream"

    hashes = [h for h in h_str.split(",") if h]
    if not hashes or not all(HEX64_RE.match(h) for h in hashes):
        return None, None

    with _MEDIA_CACHE_LOCK:
        if bin_path.is_file() and mime_path.is_file():
            return bin_path, mime_path.read_text(encoding="utf-8").strip() or "application/octet-stream"
        con = get_db()
        try:
            parts = []
            for i in range(0, len(hashes), 40):
                batch = hashes[i : i + 40]
                ph = ",".join("?" for _ in batch)
                rows = {
                    r[0]: (r[1].decode("utf-8") if isinstance(r[1], (bytes, bytearray)) else str(r[1]))
                    for r in con.execute(f"SELECT h, b FROM chunks WHERE h IN ({ph})", batch).fetchall()
                }
                for h in batch:
                    if h not in rows:
                        return None, None
                    parts.append(rows[h])
        finally:
            con.close()

        joined = "".join(parts)
        m = DATA_URL_HDR_RE.match(joined)
        if not m:
            return None, None
        mime = m.group(1).lower()
        b64_body = joined[m.end() :]
        try:
            raw_bytes = base64.b64decode(b64_body)
        except Exception:
            return None, None

        tmp_bin = bin_path.with_suffix(".bin.tmp")
        tmp_mime = mime_path.with_suffix(".mime.tmp")
        tmp_bin.write_bytes(raw_bytes)
        tmp_mime.write_text(mime, encoding="utf-8")
        os.replace(tmp_bin, bin_path)
        os.replace(tmp_mime, mime_path)
        return bin_path, mime


def invalidate_map_cache():
    global _MAP_CACHE
    with _MAP_CACHE_LOCK:
        _MAP_CACHE = None


def get_cached_default_map_payload():
    """Return (raw_bytes, gz_bytes) for default GET /api/map, cached in RAM until POST /api/save."""
    global _MAP_CACHE
    with _MAP_CACHE_LOCK:
        if _MAP_CACHE is not None:
            return _MAP_CACHE[1], _MAP_CACHE[2]
    try:
        con = get_db()
        try:
            row = con.execute("SELECT id, body FROM versions ORDER BY id DESC LIMIT 1").fetchone()
        finally:
            con.close()
        if not row:
            raw = json.dumps({"id": 0, "state": None}, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            return raw, None
        st_obj = json.loads(row[1])
        if st_obj:
            st_obj = rewrite_state_to_media_urls(st_obj)
        raw = json.dumps({"id": row[0], "state": st_obj}, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        gz = gzip.compress(raw, compresslevel=5) if len(raw) >= 512 else None
        with _MAP_CACHE_LOCK:
            _MAP_CACHE = (row[0], raw, gz)
        return raw, gz
    except Exception:
        raw = json.dumps({"id": 0, "state": None}, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        return raw, None


def prewarm_media_cache():
    """Warm /api/map RAM cache and decode latest cd-media refs to disk asynchronously at startup."""
    try:
        get_cached_default_map_payload()
        con = get_db()
        try:
            row = con.execute("SELECT body FROM versions ORDER BY id DESC LIMIT 1").fetchone()
        finally:
            con.close()
        if not row or not row[0]:
            return
        st_obj = json.loads(row[0])
        mids = set()
        def _scan(val):
            if isinstance(val, str):
                if val.startswith("cd-media:"):
                    url = register_media_ref(val)
                    mids.add(url.rsplit("/", 1)[-1])
            elif isinstance(val, list):
                for x in val:
                    _scan(x)
            elif isinstance(val, dict):
                for k, v in val.items():
                    _scan(k)
                    _scan(v)
        _scan(st_obj)
        warmed = 0
        for mid in mids:
            try:
                p, _ = materialize_media_bin(mid)
                if p:
                    warmed += 1
            except Exception:
                pass
        print(f"[VibeHost] Prewarm complete: {warmed}/{len(mids)} media refs ready")
    except Exception as exc:
        print(f"[VibeHost] Prewarm skipped: {exc}")


def resolve_file(rel_path: str):
    """Serve app code & static assets from APP_DIR (fallback to DATA_DIR/assets if present)."""
    clean = rel_path.lstrip("/")
    if not clean or clean == "index.html":
        p = APP_DIR / "index.html"
        return p if p.is_file() else None

    parts = pathlib.PurePosixPath(clean).parts
    if any(part in ("..", ".", "") for part in parts):
        return None
    if parts[0] in ("server.py", "Dockerfile", ".dockerignore", "README.md", "__pycache__", ".git"):
        return None

    for root in (APP_DIR, ASSETS_DATA_DIR):
        try:
            root_resolved = root.resolve()
            candidate = (root_resolved / clean).resolve()
            if candidate.is_relative_to(root_resolved) and candidate.is_file():
                return candidate
        except OSError:
            continue
    return None


class VibeHostHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 15

    def handle(self):
        try:
            super().handle()
        except (ConnectionResetError, BrokenPipeError, TimeoutError, OSError):
            pass

    def log_message(self, fmt, *args):
        pass

    def _send_security_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")

    def _accepts_gzip(self) -> bool:
        ae = self.headers.get("Accept-Encoding", "")
        return "gzip" in ae.lower()

    def _send_json(self, status: int, obj, extra_headers=None, send_body: bool = True):
        raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        use_gz = len(raw) >= 512 and self._accepts_gzip()
        payload = gzip.compress(raw, compresslevel=5) if use_gz else raw
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        if use_gz:
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self._send_security_headers()
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        if send_body:
            self.wfile.write(payload)

    def _send_text(self, status: int, text: str, cache_ctrl: str = "no-store", send_body: bool = True):
        raw = text.encode("utf-8")
        use_gz = len(raw) >= 512 and self._accepts_gzip()
        payload = gzip.compress(raw, compresslevel=5) if use_gz else raw
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        if use_gz:
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", cache_ctrl)
        self._send_security_headers()
        self.end_headers()
        if send_body:
            self.wfile.write(payload)

    def _read_body(self) -> bytes:
        cl_hdr = self.headers.get("Content-Length")
        if cl_hdr is not None:
            length = int(cl_hdr)
            if length < 0 or length > MAX_JSON_BODY:
                raise ValueError("Dung lượng yêu cầu vượt quá giới hạn.")
            return self.rfile.read(length) if length > 0 else b""
        return b""

    def _require_auth(self):
        sess_user = parse_session(self.headers.get("Cookie", ""))
        if not sess_user:
            return None
        con = get_db()
        try:
            row = con.execute("SELECT name FROM login WHERE id = 1").fetchone()
            if row and row[0].lower() == sess_user.lower():
                return row[0]
        finally:
            con.close()
        return None

    def _guess_mime(self, path: pathlib.Path) -> str:
        ext = path.suffix.lower()
        if ext in MIME_MAP:
            return MIME_MAP[ext]
        mt, _ = mimetypes.guess_type(str(path))
        return mt or "application/octet-stream"

    def _send_file(self, file_path: pathlib.Path, send_body: bool = True, override_ctype=None, override_cache=None, versioned: bool = False):
        st = file_path.stat()
        size = st.st_size
        ctype = override_ctype or self._guess_mime(file_path)
        ext = file_path.suffix.lower()
        is_app_data = file_path.name == "app-data.js"
        is_no_store = (override_cache is None) and (ext in (".html", ".htm") or (is_app_data and not versioned))
        is_place_asset = (override_cache is None) and ("places" in file_path.parts)
        etag = f'W/"{size}-{st.st_mtime_ns}"'
        if override_cache:
            cache_ctrl = override_cache
        elif is_app_data and versioned:
            cache_ctrl = "public, max-age=2592000, immutable"
        elif is_no_store:
            cache_ctrl = "no-cache, no-store, must-revalidate"
        elif is_place_asset:
            cache_ctrl = "no-cache, must-revalidate"
        else:
            cache_ctrl = "public, max-age=2592000"

        if not is_no_store:
            inm = self.headers.get("If-None-Match", "")
            if inm and any(tok.strip() in (etag, "*") for tok in inm.split(",")):
                self.send_response(304)
                self.send_header("ETag", etag)
                self.send_header("Cache-Control", cache_ctrl)
                self._send_security_headers()
                self.end_headers()
                return

        range_hdr = self.headers.get("Range")
        start = 0
        end = size - 1
        status = 200

        if range_hdr and size > 0:
            m = re.match(r"bytes=(\d+)-(\d*)", range_hdr.strip())
            if m:
                start = int(m.group(1))
                if m.group(2):
                    end = min(int(m.group(2)), size - 1)
                if start >= size or start > end:
                    self.send_response(416)
                    self.send_header("Content-Range", f"bytes */{size}")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                status = 206

        if status == 200 and override_cache is None and ext in _GZIP_EXTS and 512 <= size <= 4 * 1024 * 1024 and self._accepts_gzip():
            cache_key = (str(file_path), st.st_mtime_ns, size)
            with _GZIP_LOCK:
                gz_payload = _GZIP_CACHE.get(cache_key)
            if gz_payload is None:
                gz_payload = gzip.compress(file_path.read_bytes(), compresslevel=6)
                with _GZIP_LOCK:
                    if len(_GZIP_CACHE) > 64:
                        _GZIP_CACHE.clear()
                    _GZIP_CACHE[cache_key] = gz_payload
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
            self.send_header("Content-Length", str(len(gz_payload)))
            if not is_no_store:
                self.send_header("ETag", etag)
            self._send_security_headers()
            self.send_header("Cache-Control", cache_ctrl)
            if is_no_store:
                self.send_header("Pragma", "no-cache")
                self.send_header("Expires", "0")
            self.end_headers()
            if send_body:
                try:
                    self.wfile.write(gz_payload)
                except (BrokenPipeError, ConnectionResetError, TimeoutError):
                    pass
            return

        length = (end - start + 1) if size > 0 else 0
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Content-Length", str(length))
        if not is_no_store:
            self.send_header("ETag", etag)
        self._send_security_headers()
        if status == 206:
            self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        self.send_header("Cache-Control", cache_ctrl)
        if is_no_store:
            self.send_header("Pragma", "no-cache")
            self.send_header("Expires", "0")
        self.end_headers()

        if not send_body or length == 0:
            return
        with open(file_path, "rb") as f:
            f.seek(start)
            rem = length
            while rem > 0:
                chunk = f.read(min(262144, rem))
                if not chunk:
                    break
                try:
                    self.wfile.write(chunk)
                except (BrokenPipeError, ConnectionResetError, TimeoutError):
                    break
                rem -= len(chunk)

    def do_HEAD(self):
        self._handle_get(send_body=False)

    def do_GET(self):
        self._handle_get(send_body=True)

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        req_path = urllib.parse.unquote(parsed.path)
        qs = urllib.parse.parse_qs(parsed.query)

        if not req_path.startswith("/api/"):
            return self._send_json(405, {"error": "Phương thức không hỗ trợ."})

        if self.headers.get("X-CD-Map") != "1":
            return self._send_json(403, {"error": "Thiếu tiêu đề xác thực yêu cầu."})

        try:
            raw = self._read_body()
        except ValueError as exc:
            return self._send_json(413, {"error": str(exc)})

        if req_path == "/api/login":
            try:
                body = json.loads(raw.decode("utf-8"))
                name = str(body.get("name", "")).strip()
                pw = str(body.get("pass", ""))
            except Exception:
                return self._send_json(400, {"error": "Dữ liệu đăng nhập không hợp lệ."})
            init_storage()
            con = get_db()
            try:
                row = con.execute("SELECT name, salt, dk FROM login WHERE id = 1").fetchone()
            finally:
                con.close()
            if not row or name.lower() != row[0].lower():
                return self._send_json(401, {"error": "Sai tên đăng nhập hoặc mật khẩu."})
            calc = scrypt_hash(pw, row[1])
            if not hmac.compare_digest(calc, row[2]):
                return self._send_json(401, {"error": "Sai tên đăng nhập hoặc mật khẩu."})
            return self._send_json(200, {"name": row[0]}, extra_headers=[("Set-Cookie", make_cookie(row[0]))])

        if req_path == "/api/logout":
            return self._send_json(200, {"ok": True}, extra_headers=[("Set-Cookie", clear_cookie())])

        # Authenticated endpoints below
        authed_name = self._require_auth()
        if not authed_name:
            return self._send_json(401, {"error": "Phiên đăng nhập đã hết hạn. Vui lòng đăng nhập lại."})

        if req_path == "/api/account":
            try:
                body = json.loads(raw.decode("utf-8"))
                old_pw = str(body.get("old", ""))
                new_name = str(body.get("name", "")).strip()
                new_pw = str(body.get("pass", ""))
            except Exception:
                return self._send_json(400, {"error": "Dữ liệu không hợp lệ."})
            if len(new_name) < 3:
                return self._send_json(400, {"error": "Tên đăng nhập cần ít nhất 3 ký tự."})
            if len(new_pw) < 12:
                return self._send_json(400, {"error": "Mật khẩu mới cần tối thiểu 12 ký tự."})
            con = get_db()
            try:
                row = con.execute("SELECT salt, dk FROM login WHERE id = 1").fetchone()
                if not row or not hmac.compare_digest(scrypt_hash(old_pw, row[0]), row[1]):
                    return self._send_json(403, {"error": "Mật khẩu hiện tại chưa đúng."})
                new_salt = os.urandom(32).hex()
                new_dk = scrypt_hash(new_pw, new_salt)
                con.execute("UPDATE login SET name = ?, salt = ?, dk = ? WHERE id = 1", (new_name, new_salt, new_dk))
                con.commit()
            finally:
                con.close()
            return self._send_json(200, {"ok": True}, extra_headers=[("Set-Cookie", clear_cookie())])

        if req_path == "/api/needed":
            try:
                hashes = json.loads(raw.decode("utf-8"))
                if not isinstance(hashes, list) or len(hashes) > 256:
                    raise ValueError()
                valid = [str(h) for h in hashes if isinstance(h, str) and HEX64_RE.match(h)]
            except Exception:
                return self._send_json(400, {"error": "Danh sách mã tệp không hợp lệ."})
            if not valid:
                return self._send_json(200, [])
            con = get_db()
            try:
                placeholders = ",".join("?" for _ in valid)
                existing = {
                    r[0] for r in con.execute(f"SELECT h FROM chunks WHERE h IN ({placeholders})", valid).fetchall()
                }
            finally:
                con.close()
            return self._send_json(200, [h for h in valid if h not in existing])

        if req_path == "/api/chunk":
            h = (qs.get("h") or [""])[0]
            if not HEX64_RE.match(h):
                return self._send_json(400, {"error": "Mã mảnh dữ liệu không hợp lệ."})
            if len(raw) > 2 * 1024 * 1024:
                return self._send_json(413, {"error": "Mảnh dữ liệu quá lớn."})
            if hashlib.sha256(raw).hexdigest() != h:
                return self._send_json(400, {"error": "Mảnh dữ liệu bị sai lệch."})
            con = get_db()
            try:
                con.execute(
                    "INSERT OR IGNORE INTO chunks(h, b, ts) VALUES (?, ?, ?)",
                    (h, raw, int(time.time() * 1000)),
                )
                con.commit()
            finally:
                con.close()
            return self._send_json(200, {"ok": True})

        if req_path == "/api/save":
            try:
                body = json.loads(raw.decode("utf-8"))
                base_id = int(body.get("base", 0))
                state = body.get("state")
                if not isinstance(state, dict) or not isinstance(state.get("overrides"), dict) or not isinstance(state.get("customPlaces"), list):
                    raise ValueError()
                state = restore_media_urls_to_cd(state)
            except Exception:
                return self._send_json(400, {"error": "Cấu trúc dữ liệu lưu không hợp lệ."})

            state_json = json.dumps(state, ensure_ascii=False, separators=(",", ":"))
            ts_iso = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + f".{int((time.time() % 1) * 1000):03d}Z"
            used_hashes = set()
            collect_media_hashes(state, used_hashes)

            con = get_db()
            try:
                con.execute("BEGIN IMMEDIATE")
                cur_id = con.execute("SELECT COALESCE(MAX(id), 0) FROM versions").fetchone()[0]
                if cur_id != base_id:
                    con.rollback()
                    return self._send_json(409, {"error": "Dữ liệu đã thay đổi trên phiên khác, hãy tải lại trang."})
                cur = con.execute("INSERT INTO versions(ts, body) VALUES (?, ?)", (ts_iso, state_json))
                new_id = cur.lastrowid
                if used_hashes:
                    con.executemany(
                        "INSERT OR IGNORE INTO refs(v, h) VALUES (?, ?)",
                        [(new_id, h) for h in used_hashes],
                    )
                con.commit()
            except sqlite3.IntegrityError:
                con.rollback()
                return self._send_json(400, {"error": "Thiếu tệp đa phương tiện tham chiếu trên máy chủ."})
            finally:
                con.close()
            invalidate_map_cache()
            return self._send_json(200, {"id": new_id})

        return self._send_json(404, {"error": "Không tìm thấy API."})

    def _handle_get(self, send_body: bool):
        parsed = urllib.parse.urlparse(self.path)
        req_path = urllib.parse.unquote(parsed.path)
        qs = urllib.parse.parse_qs(parsed.query)

        if req_path == "/api/health":
            return self._send_json(
                200,
                {
                    "ok": True,
                    "dataDir": str(DATA_DIR),
                    "hasAssets": (APP_DIR / "tiles").is_dir() or (ASSETS_DATA_DIR / "tiles").is_dir(),
                    "hasDb": DB_PATH.is_file(),
                },
                send_body=send_body,
            )

        if req_path == "/api/map":
            ver_str = (qs.get("version") or [""])[0]
            want_raw = (qs.get("raw") or [""])[0] == "1"
            if not ver_str and not want_raw:
                raw, gz = get_cached_default_map_payload()
                use_gz = gz is not None and self._accepts_gzip()
                payload = gz if use_gz else raw
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                if use_gz:
                    self.send_header("Content-Encoding", "gzip")
                    self.send_header("Vary", "Accept-Encoding")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Cache-Control", "no-store")
                self._send_security_headers()
                self.end_headers()
                if send_body:
                    try:
                        self.wfile.write(payload)
                    except (BrokenPipeError, ConnectionResetError, TimeoutError):
                        pass
                return
            try:
                con = get_db()
                try:
                    if ver_str:
                        row = con.execute("SELECT id, body FROM versions WHERE id = ?", (int(ver_str),)).fetchone()
                    else:
                        row = con.execute("SELECT id, body FROM versions ORDER BY id DESC LIMIT 1").fetchone()
                finally:
                    con.close()
                if not row:
                    return self._send_json(200, {"id": 0, "state": None}, send_body=send_body)
                st_obj = json.loads(row[1])
                if not want_raw and st_obj:
                    st_obj = rewrite_state_to_media_urls(st_obj)
                return self._send_json(200, {"id": row[0], "state": st_obj}, send_body=send_body)
            except Exception:
                return self._send_json(200, {"id": 0, "state": None}, send_body=send_body)

        if req_path.startswith("/api/media-bin/"):
            mid = req_path[len("/api/media-bin/") :].strip("/")
            bin_path, mime = materialize_media_bin(mid)
            if not bin_path:
                return self._send_text(404, "Not Found", send_body=send_body)
            return self._send_file(
                bin_path,
                send_body=send_body,
                override_ctype=mime,
                override_cache="public, max-age=31536000, immutable",
            )

        if req_path == "/api/media":
            h_param = (qs.get("h") or [""])[0]
            hashes = [h for h in h_param.split(",") if h]
            if not hashes or len(hashes) > 64 or not all(HEX64_RE.match(h) for h in hashes):
                return self._send_json(400, {"error": "Tham số tệp không hợp lệ."}, send_body=send_body)
            con = get_db()
            try:
                placeholders = ",".join("?" for _ in hashes)
                rows = {
                    r[0]: (r[1].decode("utf-8") if isinstance(r[1], (bytes, bytearray)) else str(r[1]))
                    for r in con.execute(f"SELECT h, b FROM chunks WHERE h IN ({placeholders})", hashes).fetchall()
                }
            finally:
                con.close()
            if any(h not in rows for h in hashes):
                return self._send_json(404, {"error": "Không tìm thấy dữ liệu ảnh hoặc video."}, send_body=send_body)
            joined = "".join(rows[h] for h in hashes)
            return self._send_text(200, joined, cache_ctrl="public, max-age=31536000, immutable", send_body=send_body)

        if req_path == "/api/session":
            authed = self._require_auth()
            if not authed:
                return self._send_json(401, {"error": "Chưa đăng nhập."}, send_body=send_body)
            return self._send_json(200, {"name": authed}, send_body=send_body)

        if req_path == "/api/history":
            authed = self._require_auth()
            if not authed:
                return self._send_json(401, {"error": "Cần đăng nhập quản trị."}, send_body=send_body)
            con = get_db()
            try:
                rows = con.execute("SELECT id, ts FROM versions ORDER BY id DESC LIMIT 100").fetchall()
            finally:
                con.close()
            return self._send_json(200, [{"id": r[0], "ts": r[1]} for r in rows], send_body=send_body)

        target = resolve_file(req_path)
        if not target:
            return self._send_text(404, "Not Found", send_body=send_body)

        has_ver = bool((qs.get("v") or [""])[0])
        self._send_file(target, send_body=send_body, versioned=has_ver)


class ThreadingHTTP(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128


if __name__ == "__main__":
    init_storage()
    threading.Thread(target=prewarm_media_cache, daemon=True).start()
    print(f"[VibeHost] Listening on http://0.0.0.0:{PORT} (queue=128)")
    with ThreadingHTTP(("0.0.0.0", PORT), VibeHostHandler) as srv:
        srv.serve_forever()
