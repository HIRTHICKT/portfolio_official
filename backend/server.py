"""Secure portfolio backend serving static frontend assets, storing contact
messages in JSON with timestamps, and emailing notifications via SMTP."""

from __future__ import annotations

import hashlib
import hmac
import json
import mimetypes
import os
import re
import secrets
import smtplib
import threading
import time
from collections import deque
from datetime import datetime, timezone
from email.message import EmailMessage
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlparse

BACKEND_DIR = Path(__file__).resolve().parent
ROOT_DIR = BACKEND_DIR.parent
ASSETS_DIR = (ROOT_DIR / "assets").resolve()
INDEX_PATH = (ROOT_DIR / "index.html").resolve()
MESSAGES_PATH = (BACKEND_DIR / "data" / "messages.json").resolve()
ENV_PATH = (BACKEND_DIR / ".env").resolve()

ALLOWED_ASSET_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".svg", ".ico"}
MAX_BODY_BYTES = 16 * 1024
CSRF_TTL_SECONDS = 7200
MIN_SUBMIT_SECONDS = 1.0
RATE_LIMIT_MAX = 5
RATE_LIMIT_WINDOW = 900  # 15 minutes

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
HEADER_UNSAFE_RE = re.compile(r"[\r\n\x00-\x1f\x7f]")
MSG_UNSAFE_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

FILE_LOCK = threading.Lock()


def load_env(path: Path) -> None:
    """Load key=value pairs from a .env file without overriding os.environ."""
    if not path.is_file():
        return
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


_CLOUD_PORT_ONLY = "PORT" in os.environ and "HOST" not in os.environ
load_env(ENV_PATH)

CSRF_KEY = (os.environ.get("CSRF_SECRET") or "").encode("utf-8") or secrets.token_bytes(32)


class RateLimiter:
    """Thread-safe sliding-window rate limiter keyed by client IP."""

    def __init__(self, limit: int, window_seconds: int) -> None:
        self.limit = limit
        self.window = window_seconds
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds)."""
        now = time.monotonic()
        cutoff = now - self.window
        with self._lock:
            bucket = self._hits.setdefault(key, deque())
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= self.limit:
                retry_after = max(1, int(bucket[0] + self.window - now))
                return False, retry_after
            bucket.append(now)
            return True, 0


RATE_LIMITER = RateLimiter(RATE_LIMIT_MAX, RATE_LIMIT_WINDOW)


def issue_csrf_token() -> str:
    """Create a signed stateless CSRF token with embedded issue timestamp."""
    ts = str(int(time.time()))
    nonce = secrets.token_urlsafe(12)
    payload = f"{ts}.{nonce}".encode("utf-8")
    sig = hmac.new(CSRF_KEY, payload, hashlib.sha256).hexdigest()
    return f"{ts}.{nonce}.{sig}"


def verify_csrf_token(token: str) -> tuple[bool, str]:
    """Validate HMAC signature, expiration, and minimum fill time."""
    if not isinstance(token, str):
        return False, "Missing security token."
    parts = token.split(".")
    if len(parts) != 3:
        return False, "Invalid security token."
    ts_str, nonce, sig = parts
    if not ts_str.isdigit() or not nonce:
        return False, "Invalid security token."
    payload = f"{ts_str}.{nonce}".encode("utf-8")
    expected = hmac.new(CSRF_KEY, payload, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return False, "Security token verification failed."
    age = time.time() - int(ts_str)
    if age < 0 or age > CSRF_TTL_SECONDS:
        return False, "Session expired. Please reload the page."
    if age < MIN_SUBMIT_SECONDS:
        return False, "Submission too fast. Please wait a moment and try again."
    return True, ""


def sanitize_header_text(value: str) -> str:
    """Strip CR/LF and ASCII control characters from single-line fields."""
    return HEADER_UNSAFE_RE.sub("", value).strip()


def validate_contact_payload(data: dict) -> tuple[dict | None, str]:
    """Validate and sanitize name, email, and message fields."""
    raw_name = data.get("name")
    raw_email = data.get("email")
    raw_msg = data.get("message")
    if not all(isinstance(v, str) for v in (raw_name, raw_email, raw_msg)):
        return None, "All fields must be text."

    name = sanitize_header_text(raw_name)
    email = sanitize_header_text(raw_email)
    message = MSG_UNSAFE_RE.sub("", raw_msg.replace("\r\n", "\n").replace("\r", "\n")).strip()

    if not (2 <= len(name) <= 80):
        return None, "Name must be between 2 and 80 characters."
    if not (5 <= len(email) <= 120) or not EMAIL_RE.match(email):
        return None, "Please enter a valid email address."
    if not (5 <= len(message) <= 2000):
        return None, "Message must be between 5 and 2000 characters."

    return {"name": name, "email": email, "message": message}, ""


def append_message(record: dict) -> None:
    """Atomically append a message record to messages.json."""
    MESSAGES_PATH.parent.mkdir(parents=True, exist_ok=True)
    with FILE_LOCK:
        records: list[dict] = []
        if MESSAGES_PATH.is_file():
            try:
                loaded = json.loads(MESSAGES_PATH.read_text(encoding="utf-8"))
                if isinstance(loaded, list):
                    records = loaded
            except json.JSONDecodeError:
                records = []
        records.append(record)
        tmp_path = MESSAGES_PATH.with_suffix(".json.tmp")
        tmp_path.write_text(json.dumps(records, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(tmp_path, MESSAGES_PATH)


def send_yahoo_notification(entry: dict) -> tuple[bool, str]:
    """Send contact submission via SMTP to the private recipient email."""
    recipient = os.environ.get("RECIPIENT_EMAIL", "").strip()
    smtp_host = os.environ.get("SMTP_HOST", "smtp.mail.yahoo.com").strip()
    smtp_port = int(os.environ.get("SMTP_PORT", "465").strip() or "465")
    smtp_user = os.environ.get("SMTP_USER", "").strip()
    smtp_pass = os.environ.get("SMTP_PASS", "").strip()
    use_ssl = os.environ.get("SMTP_USE_SSL", "true").strip().lower() != "false"

    if not recipient or not smtp_user or not smtp_pass:
        return False, "SMTP credentials not configured"

    msg = EmailMessage()
    msg["Subject"] = f"Portfolio inquiry from {entry['name']}"
    msg["From"] = smtp_user
    msg["To"] = recipient
    msg["Reply-To"] = entry["email"]
    msg.set_content(
        "\n".join(
            [
                "New portfolio contact message",
                f"Timestamp (UTC): {entry['timestamp']}",
                f"Name: {entry['name']}",
                f"Email: {entry['email']}",
                "",
                "Message:",
                entry["message"],
            ]
        )
    )

    try:
        if use_ssl:
            with smtplib.SMTP_SSL(smtp_host, smtp_port, timeout=15) as server:
                server.login(smtp_user, smtp_pass)
                server.send_message(msg)
        else:
            with smtplib.SMTP(smtp_host, smtp_port, timeout=15) as server:
                server.starttls()
                server.login(smtp_user, smtp_pass)
                server.send_message(msg)
        return True, "Sent"
    except Exception as exc:  # noqa: BLE001 - logged strictly on server side
        print(f"[ERROR] SMTP send failed: {exc}", flush=True)
        return False, "SMTP delivery error"


def get_allowed_origins() -> set[str]:
    """Return configured allowed origins normalized without trailing slashes."""
    raw = os.environ.get("ALLOWED_ORIGINS", "")
    return {item.strip().rstrip("/") for item in raw.split(",") if item.strip()}


class PortfolioHandler(BaseHTTPRequestHandler):
    """HTTP handler for public portfolio assets and secured contact API."""

    server_version = "PortfolioServer/1.0"

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        print(f"[{self.log_date_time_string()}] {self.client_address[0]} - {format % args}", flush=True)

    def _send_security_headers(self, csp_nonce: str | None = None, no_store: bool = False) -> None:
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=(), display-capture=()")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        if no_store:
            self.send_header("Cache-Control", "no-store, max-age=0")
        if csp_nonce is not None:
            csp = (
                "default-src 'self'; "
                f"script-src 'self' 'nonce-{csp_nonce}'; "
                "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
                "font-src 'self' https://fonts.gstatic.com; "
                "img-src 'self' data:; "
                "connect-src 'self'; "
                "object-src 'none'; "
                "base-uri 'self'; "
                "form-action 'self'; "
                "frame-ancestors 'none'"
            )
            self.send_header("Content-Security-Policy", csp)

    def _send_json(
        self,
        status: int,
        payload: dict,
        extra_headers: dict[str, str] | None = None,
        send_body: bool = True,
    ) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._send_security_headers(no_store=True)
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if send_body:
            self.wfile.write(body)

    def _client_ip(self) -> str:
        forwarded = self.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        return forwarded or self.client_address[0]

    def _verify_same_origin(self) -> bool:
        sec_fetch = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if sec_fetch == "cross-site":
            return False

        host = (self.headers.get("Host") or "").strip().lower()
        allowed = get_allowed_origins()
        origin = (self.headers.get("Origin") or "").strip().rstrip("/")
        referer = (self.headers.get("Referer") or "").strip()

        if origin:
            if origin in allowed:
                return True
            parsed = urlparse(origin)
            return bool(host and parsed.netloc.lower() == host)

        if referer:
            parsed = urlparse(referer)
            ref_origin = f"{parsed.scheme}://{parsed.netloc}".rstrip("/")
            if ref_origin in allowed:
                return True
            return bool(host and parsed.netloc.lower() == host)

        # Reject missing Origin & Referer on POST to block automated non-browser CSRF
        return False

    def do_HEAD(self) -> None:  # noqa: N802
        self._handle_get_or_head(send_body=False)

    def do_GET(self) -> None:  # noqa: N802
        self._handle_get_or_head(send_body=True)

    def _handle_get_or_head(self, send_body: bool) -> None:
        parsed = urlparse(self.path)
        req_path = unquote(parsed.path)

        if req_path == "/favicon.ico":
            self.send_response(HTTPStatus.NO_CONTENT)
            self._send_security_headers()
            self.end_headers()
            return

        if req_path == "/api/health":
            self._send_json(HTTPStatus.OK, {"ok": True}, send_body=send_body)
            return

        if req_path == "/api/csrf":
            self._send_json(HTTPStatus.OK, {"token": issue_csrf_token()}, send_body=send_body)
            return

        if req_path in ("/", "/index.html"):
            if not INDEX_PATH.is_file():
                self.send_error(HTTPStatus.NOT_FOUND)
                return
            nonce = secrets.token_urlsafe(16)
            html_text = INDEX_PATH.read_text(encoding="utf-8").replace("__CSP_NONCE__", nonce)
            data = html_text.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self._send_security_headers(csp_nonce=nonce)
            self.end_headers()
            if send_body:
                self.wfile.write(data)
            return

        if req_path.startswith("/assets/"):
            rel = req_path[len("/assets/"):]
            if not rel or "\\" in rel or ".." in rel.split("/"):
                self.send_error(HTTPStatus.FORBIDDEN)
                return
            target = (ASSETS_DIR / rel).resolve()
            if not target.is_relative_to(ASSETS_DIR) or not target.is_file():
                self.send_error(HTTPStatus.NOT_FOUND)
                return
            if target.suffix.lower() not in ALLOWED_ASSET_EXTS:
                self.send_error(HTTPStatus.FORBIDDEN)
                return
            mime, _ = mimetypes.guess_type(str(target))
            data = target.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", mime or "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "public, max-age=3600")
            self._send_security_headers()
            self.end_headers()
            if send_body:
                self.wfile.write(data)
            return

        # Explicitly block access to backend/, .env, .git, *.json, *.py, etc.
        self.send_error(HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path != "/api/contact":
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found."})
            return

        if not self._verify_same_origin():
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Invalid request origin."})
            return

        client_ip = self._client_ip()
        allowed, retry_after = RATE_LIMITER.allow(client_ip)
        if not allowed:
            self._send_json(
                HTTPStatus.TOO_MANY_REQUESTS,
                {"ok": False, "error": "Too many messages sent. Please try again later."},
                extra_headers={"Retry-After": str(retry_after)},
            )
            return

        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            self._send_json(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"ok": False, "error": "JSON required."})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Invalid Content-Length."})
            return
        if length <= 0 or length > MAX_BODY_BYTES:
            self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"ok": False, "error": "Payload size rejected."})
            return

        raw_body = self.rfile.read(length)
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Malformed JSON."})
            return

        if not isinstance(payload, dict):
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Invalid payload."})
            return

        # Honeypot trap: silently accept without storing or emailing
        if str(payload.get("_honey") or "").strip():
            self._send_json(HTTPStatus.OK, {"ok": True, "message": "Message received."})
            return

        token_ok, token_err = verify_csrf_token(payload.get("_token", ""))
        if not token_ok:
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": token_err})
            return

        cleaned, val_err = validate_contact_payload(payload)
        if not cleaned:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": val_err})
            return

        entry = {
            "id": secrets.token_hex(8),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "name": cleaned["name"],
            "email": cleaned["email"],
            "message": cleaned["message"],
            "ip_hash": hashlib.sha256(CSRF_KEY + client_ip.encode("utf-8")).hexdigest()[:16],
            "emailed": False,
        }

        emailed, smtp_note = send_yahoo_notification(entry)
        entry["emailed"] = emailed
        append_message(entry)

        if emailed:
            self._send_json(
                HTTPStatus.OK,
                {"ok": True, "saved": True, "emailed": True, "message": "Message sent! Thanks for reaching out."},
            )
            return

        print(f"[INFO] Message {entry['id']} saved to messages.json ({smtp_note})", flush=True)
        self._send_json(
            HTTPStatus.CREATED,
            {
                "ok": True,
                "saved": True,
                "emailed": False,
                "message": "Message saved securely! Thank you for reaching out.",
            },
        )


def main() -> None:
    """Start the threaded HTTP portfolio server."""
    is_render = bool(os.environ.get("RENDER") or os.environ.get("RENDER_SERVICE_ID"))
    default_host = "0.0.0.0" if (is_render or _CLOUD_PORT_ONLY) else "127.0.0.1"
    host = (os.environ.get("HOST") or default_host).strip()
    if is_render and host in ("", "127.0.0.1", "localhost"):
        host = "0.0.0.0"
    port = int(os.environ.get("PORT", "8000").strip() or "8000")
    smtp_ready = bool(
        os.environ.get("RECIPIENT_EMAIL", "").strip()
        and os.environ.get("SMTP_USER", "").strip()
        and os.environ.get("SMTP_PASS", "").strip()
    )
    print(f"Portfolio server running at http://{host}:{port}", flush=True)
    print(f"JSON message store: {MESSAGES_PATH}", flush=True)
    print(
        f"SMTP Yahoo delivery: {'ACTIVE' if smtp_ready else 'NOT CONFIGURED (set SMTP_USER & SMTP_PASS in backend/.env)'}",
        flush=True,
    )
    server = ThreadingHTTPServer((host, port), PortfolioHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down server.", flush=True)
        server.server_close()


if __name__ == "__main__":
    main()
